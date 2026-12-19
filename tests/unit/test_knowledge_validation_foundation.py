"""Unit and safety tests for FeatureGuard M17.2 validation overlay models & storage."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from featureguard.knowledge import (
    VALIDATION_SCHEMA_VERSION,
    ApplicabilityContext,
    ConfidenceBreakdown,
    ContradictionKind,
    ContradictionRecord,
    KnowledgeConfidence,
    KnowledgeStorageError,
    MemoryScope,
    ReliabilityState,
    ReviewActionKind,
    ValidationAssessment,
    ValidationEvidenceSourceKind,
    ValidationObservation,
    ValidationOutcome,
    ValidationOverlayStore,
    ValidationReviewDecision,
    compute_independence_key,
    compute_project_origin_hash,
)


def _make_obs(obs_id: str = "obs-001", kid: str = "ki-001") -> ValidationObservation:
    ctx = ApplicabilityContext(
        framework="fastapi",
        framework_version_range=">=0.100,<1.0",
        python_minor="3.14",
        api_behavior_tag="delete-204-get-404",
        config_tags=("pydantic-v2",),
    )
    ind = compute_independence_key("proj-alpha", "run-001")
    org = compute_project_origin_hash("proj-alpha")
    base = {
        "schema_version": VALIDATION_SCHEMA_VERSION,
        "observation_id": obs_id,
        "knowledge_id": kid,
        "knowledge_content_sha256": "a" * 64,
        "source_kind": ValidationEvidenceSourceKind.M4_RESULT.value,
        "source_id": "run-001",
        "source_sha256": "b" * 64,
        "independence_key": ind,
        "project_origin_hash": org,
        "scope": MemoryScope.PROJECT_LOCAL.value,
        "outcome": ValidationOutcome.SUPPORTS.value,
        "context": ctx.to_dict(),
        "summary": "Confirmed GET 404 after DELETE 204.",
    }
    return ValidationObservation(
        observation_id=obs_id,
        schema_version=VALIDATION_SCHEMA_VERSION,
        knowledge_id=kid,
        knowledge_content_sha256="a" * 64,
        source_kind=ValidationEvidenceSourceKind.M4_RESULT,
        source_id="run-001",
        source_sha256="b" * 64,
        independence_key=ind,
        project_origin_hash=org,
        scope=MemoryScope.PROJECT_LOCAL,
        outcome=ValidationOutcome.SUPPORTS,
        context=ctx,
        summary="Confirmed GET 404 after DELETE 204.",
        observed_at="2026-12-19T11:00:00+00:00",
        observation_sha256=ValidationObservation.compute_sha256(base),
    )


class TestValidationFoundation(unittest.TestCase):
    def test_independence_key_and_origin_hash_are_deterministic(self) -> None:
        k1 = compute_independence_key("proj-alpha", "run-1")
        k2 = compute_independence_key("proj-alpha", "run-1")
        k3 = compute_independence_key("proj-alpha", "run-2")
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)
        self.assertNotIn("proj-alpha", k1)
        self.assertNotIn("proj-alpha", compute_project_origin_hash("proj-alpha"))

    def test_overlay_store_round_trip_tamper_and_traversal_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ValidationOverlayStore(Path(tmp) / "memory")
            obs = _make_obs()
            store.save_observation(obs)
            self.assertEqual(store.list_observations("ki-001"), (obs,))

            # Overwrite protection on observations
            with self.assertRaises(KnowledgeStorageError):
                store.save_observation(obs, overwrite=False)

            # Tamper detection on observation
            bad_path = store.base_dir / "observations" / "obs-001.json"
            bad_path.write_text(bad_path.read_text(encoding="utf-8").replace("Confirmed", "Tampered"), encoding="utf-8")
            with self.assertRaises(KnowledgeStorageError):
                store.list_observations()

            # Traversal rejected
            with self.assertRaises(KnowledgeStorageError):
                store.load_assessment("../escape")

            # Assessment, contradiction, and review round-trips
            cb = ConfidenceBreakdown(
                calibrated_confidence=KnowledgeConfidence.LOW,
                independent_supporting_runs=1,
                distinct_project_origins=1,
                independent_contradicting_runs=0,
                evidence_tier_score=2,
                has_human_validation=False,
                is_stale=False,
                is_disputed=False,
                reasons=("single independent observation",),
            )
            assess = ValidationAssessment(
                assessment_id="va-1",
                schema_version=VALIDATION_SCHEMA_VERSION,
                knowledge_id="ki-001",
                knowledge_content_sha256="a" * 64,
                reliability_state=ReliabilityState.UNVALIDATED,
                confidence_breakdown=cb,
                revalidation_suggested=False,
                freshness_reasons=(),
                assessed_at="2026-12-19T11:00:00+00:00",
            )
            store.save_assessment(assess)
            self.assertEqual(store.load_assessment("ki-001"), assess)

            ctr = ContradictionRecord(
                contradiction_id="ctr-1",
                schema_version=VALIDATION_SCHEMA_VERSION,
                knowledge_id="ki-001",
                kind=ContradictionKind.CONTEXT_DEPENDENT,
                observation_a_id="obs-001",
                observation_b_id="obs-002",
                explanation="Different Pydantic validator configuration.",
                resolved=False,
                resolution_note=None,
                recorded_at="2026-12-19T11:00:00+00:00",
            )
            store.save_contradiction(ctr)
            self.assertEqual(store.list_contradictions("ki-001"), (ctr,))

            rev = ValidationReviewDecision(
                review_id="rev-1",
                schema_version=VALIDATION_SCHEMA_VERSION,
                knowledge_id="ki-001",
                knowledge_content_sha256="a" * 64,
                action=ReviewActionKind.VALIDATE,
                previous_state=ReliabilityState.UNVALIDATED,
                new_state=ReliabilityState.VALIDATED,
                reviewer_id="alice",
                reason="Confirmed across two runs.",
                recorded_at="2026-12-19T11:05:00+00:00",
            )
            store.save_review(rev)
            self.assertEqual(store.list_reviews("ki-001"), (rev,))


if __name__ == "__main__":
    unittest.main()
