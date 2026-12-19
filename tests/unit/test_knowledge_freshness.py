"""Unit tests for FeatureGuard M17.6 freshness and applicability engine."""

from __future__ import annotations

from datetime import datetime, timezone
import unittest

from featureguard.knowledge import (
    KNOWLEDGE_SCHEMA_VERSION,
    VALIDATION_SCHEMA_VERSION,
    ApplicabilityContext,
    ApplicabilityStatus,
    ContradictionKind,
    ContradictionRecord,
    CurrentEnvironmentContext,
    FreshnessStatus,
    FreshnessThresholds,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
    ValidationEvidenceSourceKind,
    ValidationObservation,
    ValidationOutcome,
    compute_independence_key,
    compute_project_origin_hash,
    evaluate_freshness_and_applicability,
)


def _item() -> KnowledgeItem:
    prov = KnowledgeProvenance(
        project_id="proj-a",
        framework_tags=("fastapi",),
        sources=(KnowledgeSource("exp", "e1", "a" * 64, "2025-01-01T00:00:00+00:00"),),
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
        "confidence": KnowledgeConfidence.MEDIUM.value,
        "validation_status": KnowledgeValidationStatus.VALIDATED_DETERMINISTIC.value,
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
        confidence=KnowledgeConfidence.MEDIUM,
        validation_status=KnowledgeValidationStatus.VALIDATED_DETERMINISTIC,
        provenance=prov,
        revision=1,
        supersedes_id=None,
        relationships=(),
        content_sha256=KnowledgeItem.compute_sha256(payload),
        advisory_only=True,
    )


def _obs(observed_at: str) -> ValidationObservation:
    ctx = ApplicabilityContext(framework="fastapi", framework_version_range=">=0.100,<1.0")
    ind = compute_independence_key("proj-a", "wf-1")
    org = compute_project_origin_hash("proj-a")
    base = {
        "schema_version": VALIDATION_SCHEMA_VERSION,
        "observation_id": "obs-1",
        "knowledge_id": "ki-1",
        "knowledge_content_sha256": "a" * 64,
        "source_kind": ValidationEvidenceSourceKind.M4_RESULT.value,
        "source_id": "rep-1",
        "source_sha256": "c" * 64,
        "independence_key": ind,
        "project_origin_hash": org,
        "scope": MemoryScope.PROJECT_LOCAL.value,
        "outcome": ValidationOutcome.SUPPORTS.value,
        "context": ctx.to_dict(),
        "summary": "Confirmed.",
    }
    return ValidationObservation(
        observation_id="obs-1",
        schema_version=VALIDATION_SCHEMA_VERSION,
        knowledge_id="ki-1",
        knowledge_content_sha256="a" * 64,
        source_kind=ValidationEvidenceSourceKind.M4_RESULT,
        source_id="rep-1",
        source_sha256="c" * 64,
        independence_key=ind,
        project_origin_hash=org,
        scope=MemoryScope.PROJECT_LOCAL,
        outcome=ValidationOutcome.SUPPORTS,
        context=ctx,
        summary="Confirmed.",
        observed_at=observed_at,
        observation_sha256=ValidationObservation.compute_sha256(base),
    )


class TestFreshnessAndApplicability(unittest.TestCase):
    def test_old_but_compatible_is_not_stale_and_fresh_incompatible_is_stale(self) -> None:
        item = _item()
        hist = ApplicabilityContext(
            framework="fastapi",
            framework_version_range=">=0.100,<1.0",
            python_minor="3.13",
            config_tags=("pydantic-v2",),
        )
        now = datetime(2026, 12, 19, tzinfo=timezone.utc)

        # Old (> 365 days) but fully compatible -> APPLICABLE + REVALIDATION_SUGGESTED (NOT STALE!)
        old_obs = _obs("2025-01-01T00:00:00+00:00")
        cur_same = CurrentEnvironmentContext(
            framework="fastapi",
            framework_version="0.166.0",
            python_minor="3.13",
            config_tags=("pydantic-v2",),
        )
        res_old = evaluate_freshness_and_applicability(
            item,
            hist,
            cur_same,
            observations=[old_obs],
            now=now,
            thresholds=FreshnessThresholds(max_age_days_before_revalidation=180),
        )
        self.assertEqual(res_old.applicability_status, ApplicabilityStatus.APPLICABLE)
        self.assertEqual(res_old.freshness_status, FreshnessStatus.REVALIDATION_SUGGESTED)
        self.assertTrue(res_old.revalidation_recommended)

        # Fresh observation but major framework bump (0.x -> 1.x) -> INCOMPATIBLE + STALE
        fresh_obs = _obs("2026-12-18T00:00:00+00:00")
        cur_major = CurrentEnvironmentContext(
            framework="fastapi",
            framework_version="1.2.0",
            python_minor="3.13",
            config_tags=("pydantic-v2",),
        )
        res_inc = evaluate_freshness_and_applicability(
            item,
            hist,
            cur_major,
            observations=[fresh_obs],
            now=now,
        )
        self.assertEqual(res_inc.applicability_status, ApplicabilityStatus.INCOMPATIBLE)
        self.assertEqual(res_inc.freshness_status, FreshnessStatus.STALE)
        self.assertIn("framework_version", res_inc.mismatched_fields)

    def test_unknown_runtime_drift_superseded_and_contradiction(self) -> None:
        item = _item()
        hist = ApplicabilityContext(framework="fastapi", python_minor="3.13")
        now = datetime(2026, 12, 19, tzinfo=timezone.utc)

        # Missing current context -> UNKNOWN (not INCOMPATIBLE!)
        res_unk = evaluate_freshness_and_applicability(item, hist, CurrentEnvironmentContext(), now=now)
        self.assertEqual(res_unk.applicability_status, ApplicabilityStatus.UNKNOWN)
        self.assertEqual(res_unk.freshness_status, FreshnessStatus.UNKNOWN)

        # Python 3.13 -> 3.14 soft drift -> POSSIBLY_APPLICABLE + REVALIDATION_SUGGESTED
        res_py = evaluate_freshness_and_applicability(
            item,
            hist,
            CurrentEnvironmentContext(framework="fastapi", python_minor="3.14"),
            observations=[_obs("2026-12-18T00:00:00+00:00")],
            now=now,
        )
        self.assertEqual(res_py.applicability_status, ApplicabilityStatus.POSSIBLY_APPLICABLE)
        self.assertEqual(res_py.freshness_status, FreshnessStatus.REVALIDATION_SUGGESTED)

        # Superseded -> STALE
        res_sup = evaluate_freshness_and_applicability(
            item,
            hist,
            CurrentEnvironmentContext(framework="fastapi", python_minor="3.13"),
            superseded_by_id="ki-2",
            now=now,
        )
        self.assertEqual(res_sup.freshness_status, FreshnessStatus.STALE)

        # Unresolved genuine contradiction -> STALE
        ctr = ContradictionRecord(
            contradiction_id="ctr-1",
            schema_version=VALIDATION_SCHEMA_VERSION,
            knowledge_id="ki-1",
            kind=ContradictionKind.GENUINE_CONTRADICTION,
            observation_a_id="o1",
            observation_b_id="o2",
            explanation="Conflict.",
            resolved=False,
            resolution_note=None,
            recorded_at="2026-12-19T00:00:00+00:00",
        )
        res_ctr = evaluate_freshness_and_applicability(
            item,
            hist,
            CurrentEnvironmentContext(framework="fastapi", python_minor="3.13"),
            contradictions=[ctr],
            now=now,
        )
        self.assertEqual(res_ctr.freshness_status, FreshnessStatus.STALE)
        # Original M16 item confidence remains untouched
        self.assertEqual(item.confidence, KnowledgeConfidence.MEDIUM)


if __name__ == "__main__":
    unittest.main()
