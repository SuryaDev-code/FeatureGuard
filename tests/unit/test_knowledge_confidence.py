"""Unit and adversarial calibration tests for FeatureGuard M17.4."""

from __future__ import annotations

import unittest

from featureguard.knowledge import (
    KNOWLEDGE_SCHEMA_VERSION,
    VALIDATION_SCHEMA_VERSION,
    ApplicabilityContext,
    ContradictionKind,
    ContradictionRecord,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
    ReliabilityState,
    ValidationEvidenceSourceKind,
    ValidationObservation,
    ValidationOutcome,
    build_validation_assessment,
    calibrate_confidence,
    compute_independence_key,
    compute_project_origin_hash,
)


def _obs(
    oid: str,
    *,
    project_id: str = "proj-a",
    event_id: str = "wf-1",
    source_kind: ValidationEvidenceSourceKind = ValidationEvidenceSourceKind.M4_RESULT,
    outcome: ValidationOutcome = ValidationOutcome.SUPPORTS,
) -> ValidationObservation:
    ctx = ApplicabilityContext(framework="fastapi")
    ind = compute_independence_key(project_id, event_id)
    org = compute_project_origin_hash(project_id)
    base = {
        "schema_version": VALIDATION_SCHEMA_VERSION,
        "observation_id": oid,
        "knowledge_id": "ki-1",
        "knowledge_content_sha256": "a" * 64,
        "source_kind": source_kind.value,
        "source_id": oid,
        "source_sha256": oid.ljust(64, "0")[:64],
        "independence_key": ind,
        "project_origin_hash": org,
        "scope": MemoryScope.PROJECT_LOCAL.value,
        "outcome": outcome.value,
        "context": ctx.to_dict(),
        "summary": "Observation summary.",
    }
    return ValidationObservation(
        observation_id=oid,
        schema_version=VALIDATION_SCHEMA_VERSION,
        knowledge_id="ki-1",
        knowledge_content_sha256="a" * 64,
        source_kind=source_kind,
        source_id=oid,
        source_sha256=oid.ljust(64, "0")[:64],
        independence_key=ind,
        project_origin_hash=org,
        scope=MemoryScope.PROJECT_LOCAL,
        outcome=outcome,
        context=ctx,
        summary="Observation summary.",
        observed_at="2026-12-19T11:00:00+00:00",
        observation_sha256=ValidationObservation.compute_sha256(base),
    )


def _item() -> KnowledgeItem:
    prov = KnowledgeProvenance(
        project_id="proj-a",
        framework_tags=("fastapi",),
        sources=(KnowledgeSource("exp", "e1", "a" * 64, "2026-12-19T10:00:00+00:00"),),
        origin_sha256="b" * 64,
    )
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": "ki-1",
        "scope": MemoryScope.PROJECT_LOCAL.value,
        "category": KnowledgeCategory.DEFECT_PATTERN.value,
        "title": "DELETE defect",
        "summary": "DELETE 204 followed by GET 404.",
        "pattern_tags": ["delete"],
        "framework_tags": ["fastapi"],
        "recommended_checks": ["GET 404"],
        "limitations": ["Advisory"],
        "confidence": KnowledgeConfidence.LOW.value,
        "validation_status": KnowledgeValidationStatus.HUMAN_APPROVED.value,
        "provenance": prov.to_dict(),
        "revision": 1,
        "supersedes_id": None,
        "relationships": [],
        "advisory_only": True,
    }
    return KnowledgeItem(
        knowledge_id="ki-1",
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        scope=MemoryScope.PROJECT_LOCAL,
        category=KnowledgeCategory.DEFECT_PATTERN,
        title="DELETE defect",
        summary="DELETE 204 followed by GET 404.",
        pattern_tags=("delete",),
        framework_tags=("fastapi",),
        recommended_checks=("GET 404",),
        limitations=("Advisory",),
        confidence=KnowledgeConfidence.LOW,
        validation_status=KnowledgeValidationStatus.HUMAN_APPROVED,
        provenance=prov,
        revision=1,
        supersedes_id=None,
        relationships=(),
        content_sha256=KnowledgeItem.compute_sha256(payload),
        advisory_only=True,
    )


class TestConfidenceCalibration(unittest.TestCase):
    def test_zero_one_and_ten_duplicate_captures_match_single_observation(self) -> None:
        empty = calibrate_confidence([])
        self.assertEqual(empty.breakdown.calibrated_confidence, KnowledgeConfidence.LOW)
        self.assertEqual(empty.reliability_state, ReliabilityState.UNVALIDATED)
        self.assertEqual(empty.score, 0)

        one = calibrate_confidence([_obs("o1", project_id="proj-a", event_id="wf-1")])
        ten = calibrate_confidence(
            [_obs(f"dup-{i}", project_id="proj-a", event_id="wf-1") for i in range(10)]
        )
        # 10 captures of the same run produce identical score & confidence as 1 capture
        self.assertEqual(one.score, ten.score)
        self.assertEqual(one.breakdown.independent_supporting_runs, 1)
        self.assertEqual(ten.breakdown.independent_supporting_runs, 1)
        self.assertEqual(one.breakdown.calibrated_confidence, KnowledgeConfidence.LOW)
        self.assertEqual(ten.breakdown.calibrated_confidence, KnowledgeConfidence.LOW)

    def test_cross_project_runtime_plus_human_reaches_high(self) -> None:
        obs = [
            _obs("o1", project_id="proj-a", event_id="wf-1", source_kind=ValidationEvidenceSourceKind.M4_RESULT),
            _obs("o2", project_id="proj-b", event_id="wf-2", source_kind=ValidationEvidenceSourceKind.INDEPENDENT_PROJECT),
        ]
        res = calibrate_confidence(obs, human_validated=True)
        self.assertEqual(res.breakdown.calibrated_confidence, KnowledgeConfidence.HIGH)
        self.assertEqual(res.reliability_state, ReliabilityState.VALIDATED)
        self.assertGreaterEqual(res.score, 75)
        self.assertEqual(res.breakdown.distinct_project_origins, 2)

        # Static-only observations across 2 projects cannot reach HIGH
        static_obs = [
            _obs("s1", project_id="proj-a", event_id="wf-1", source_kind=ValidationEvidenceSourceKind.M10_STATIC),
            _obs("s2", project_id="proj-b", event_id="wf-2", source_kind=ValidationEvidenceSourceKind.M10_STATIC),
        ]
        sres = calibrate_confidence(static_obs, human_validated=True)
        self.assertEqual(sres.quality_points, 0)
        self.assertNotEqual(sres.breakdown.calibrated_confidence, KnowledgeConfidence.HIGH)

    def test_contradictions_incompatibility_staleness_and_immutability(self) -> None:
        obs = [
            _obs("o1", project_id="proj-a", event_id="wf-1"),
            _obs("o2", project_id="proj-b", event_id="wf-2"),
            _obs("c1", project_id="proj-c", event_id="wf-3", outcome=ValidationOutcome.CONTRADICTS),
        ]
        ctr = ContradictionRecord(
            contradiction_id="ctr-1",
            schema_version=VALIDATION_SCHEMA_VERSION,
            knowledge_id="ki-1",
            kind=ContradictionKind.GENUINE_CONTRADICTION,
            observation_a_id="o1",
            observation_b_id="c1",
            explanation="Conflicting HTTP status.",
            resolved=False,
            resolution_note=None,
            recorded_at="2026-12-19T11:00:00+00:00",
        )
        disp = calibrate_confidence(obs, contradictions=[ctr], human_validated=True)
        self.assertTrue(disp.breakdown.is_disputed)
        self.assertEqual(disp.reliability_state, ReliabilityState.DISPUTED)
        self.assertEqual(disp.breakdown.calibrated_confidence, KnowledgeConfidence.LOW)

        # Incompatible version caps at LOW
        inc = calibrate_confidence(obs[:2], human_validated=True, is_incompatible=True)
        self.assertEqual(inc.breakdown.calibrated_confidence, KnowledgeConfidence.LOW)

        # Old but valid (revalidation_suggested only, not stale) keeps MEDIUM/HIGH
        aged = calibrate_confidence(obs[:2], human_validated=True, revalidation_suggested=True)
        self.assertEqual(aged.freshness_penalty, 5)
        self.assertEqual(aged.breakdown.calibrated_confidence, KnowledgeConfidence.HIGH)

        # Stale caps at LOW
        stale = calibrate_confidence(obs[:2], human_validated=True, is_stale=True)
        self.assertEqual(stale.reliability_state, ReliabilityState.STALE)
        self.assertEqual(stale.breakdown.calibrated_confidence, KnowledgeConfidence.LOW)

        # build_validation_assessment is deterministic and leaves M16 item confidence unchanged
        item = _item()
        a1 = build_validation_assessment(item, obs[:2], human_validated=True, assessed_at="2026-12-19T11:00:00+00:00")
        a2 = build_validation_assessment(item, obs[:2], human_validated=True, assessed_at="2026-12-19T12:00:00+00:00")
        self.assertEqual(a1.assessment_id, a2.assessment_id)
        self.assertEqual(item.confidence, KnowledgeConfidence.LOW)


if __name__ == "__main__":
    unittest.main()
