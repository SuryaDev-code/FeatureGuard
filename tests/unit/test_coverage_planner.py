"""Unit tests for M18.6 gap detection, redundancy, marginal gain, and advisory planning."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from featureguard.coverage import (
    COVERAGE_SCHEMA_VERSION,
    CoverageGapKind,
    CoverageMatrix,
    GapCertainty,
    ScenarioCoverageProfile,
    compute_marginal_coverage_gain,
    detect_redundant_scenarios,
    identify_coverage_gaps,
    prioritize_with_advisory_knowledge,
)
from featureguard.knowledge import (
    KNOWLEDGE_SCHEMA_VERSION,
    VALIDATION_SCHEMA_VERSION,
    ConfidenceBreakdown,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    ReliabilityState,
    ValidationAssessment,
    ValidationOverlayStore,
)
from featureguard.project import create_project


def _empty_matrix() -> CoverageMatrix:
    return CoverageMatrix("cov-1", COVERAGE_SCHEMA_VERSION, "SPEC-1", "run-1")


def _seed_item(store: ProjectMemoryStore, kid: str, pid: str) -> KnowledgeItem:
    prov = KnowledgeProvenance(pid, ("fastapi",), (KnowledgeSource("exp", "e1", "a" * 64, "2026-12-19T10:00:00+00:00"),), "b" * 64)
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": kid,
        "scope": MemoryScope.PROJECT_LOCAL.value,
        "category": KnowledgeCategory.DEFECT_PATTERN.value,
        "title": "DELETE missing state mutation",
        "summary": "Check GET 404 after DELETE 204.",
        "pattern_tags": ["delete"],
        "framework_tags": ["fastapi"],
        "recommended_checks": ["GET 404 after DELETE 204"],
        "limitations": ["Advisory"],
        "confidence": KnowledgeConfidence.LOW.value,
        "validation_status": KnowledgeValidationStatus.VALIDATED_DETERMINISTIC.value,
        "provenance": prov.to_dict(),
        "revision": 1,
        "supersedes_id": None,
        "relationships": [],
        "advisory_only": True,
    }
    item = KnowledgeItem(
        kid, KNOWLEDGE_SCHEMA_VERSION, MemoryScope.PROJECT_LOCAL, KnowledgeCategory.DEFECT_PATTERN,
        "DELETE missing state mutation", "Check GET 404 after DELETE 204.", ("delete",), ("fastapi",),
        ("GET 404 after DELETE 204",), ("Advisory",), KnowledgeConfidence.LOW,
        KnowledgeValidationStatus.VALIDATED_DETERMINISTIC, prov, 1, None, (), KnowledgeItem.compute_sha256(payload), True,
    )
    store.save_item(item)
    return item


class TestCoveragePlanner(unittest.TestCase):
    def test_gap_detection_negative_boundary_and_unknown_metadata(self) -> None:
        gaps = identify_coverage_gaps(
            _empty_matrix(),
            required_negative_claims=frozenset({"REQ-001:constraints[0]"}),
            required_boundary_claims=frozenset({"REQ-002:constraints[1]"}),
            missing_metadata_notes=("Missing state model metadata.",),
        )
        kinds = {g.gap.kind for g in gaps}
        self.assertIn(CoverageGapKind.MISSING_NEGATIVE_CASE, kinds)
        self.assertIn(CoverageGapKind.MISSING_BOUNDARY_CASE, kinds)
        self.assertTrue(any(g.certainty is GapCertainty.UNKNOWN for g in gaps))

    def test_redundancy_preserves_order_and_expected_value_differences(self) -> None:
        s_full = ScenarioCoverageProfile("SCN-1", frozenset({"c1", "c2"}), frozenset({"t1"}), frozenset(), frozenset(), frozenset({"sig-a", "sig-b"}), ("s1", "s2"))
        s_dup = ScenarioCoverageProfile("SCN-2", frozenset({"c1", "c2"}), frozenset({"t1"}), frozenset(), frozenset(), frozenset({"sig-a", "sig-b"}), ("s1", "s2"))
        s_sub = ScenarioCoverageProfile("SCN-3", frozenset({"c1"}), frozenset({"t1"}), frozenset(), frozenset(), frozenset({"sig-a"}), ("s1", "s2"))
        s_order = ScenarioCoverageProfile("SCN-4", frozenset({"c1", "c2"}), frozenset({"t1"}), frozenset(), frozenset(), frozenset({"sig-a", "sig-b"}), ("s2", "s1"))
        s_diff = ScenarioCoverageProfile("SCN-5", frozenset({"c1", "c2"}), frozenset({"t1"}), frozenset(), frozenset(), frozenset({"sig-c"}), ("s1", "s2"))
        reds = detect_redundant_scenarios([s_full, s_dup, s_sub, s_order, s_diff])
        red_ids = {r.scenario_id for r in reds}
        self.assertIn("SCN-2", red_ids)
        self.assertIn("SCN-3", red_ids)
        self.assertNotIn("SCN-4", red_ids)
        self.assertNotIn("SCN-5", red_ids)

    def test_marginal_gain_and_prioritization_with_advisory_knowledge(self) -> None:
        s1 = ScenarioCoverageProfile("SCN-A", frozenset({"c1"}), frozenset({"t1"}), frozenset(), frozenset(), frozenset({"a"}), ("s1",))
        s2 = ScenarioCoverageProfile("SCN-B", frozenset({"c1", "c2"}), frozenset({"t1", "t2"}), frozenset({"n1"}), frozenset(), frozenset({"a", "b"}), ("s1", "s2"))
        g = compute_marginal_coverage_gain(s2, already_covered_claims=frozenset({"c1"}))
        self.assertEqual(g.new_claims, 1)
        self.assertEqual(g.new_negative_cases, 1)
        self.assertEqual(g.total_gain, 5)

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            handle = create_project(proj, "PlannerDemo")
            pid = handle.metadata.project_id
            pstore = ProjectMemoryStore(proj)
            ov = ValidationOverlayStore(pstore.base_dir)
            _seed_item(pstore, "ki-ok", pid)
            _seed_item(pstore, "ki-rej", pid)
            cb = ConfidenceBreakdown(KnowledgeConfidence.HIGH, 2, 2, 0, 2, True, False, False, ("ok",))
            ov.save_assessment(ValidationAssessment("va-1", VALIDATION_SCHEMA_VERSION, "ki-ok", "a" * 64, ReliabilityState.VALIDATED, cb, False, (), "2026-12-19T12:00:00+00:00"))
            ov.save_assessment(ValidationAssessment("va-2", VALIDATION_SCHEMA_VERSION, "ki-rej", "a" * 64, ReliabilityState.REJECTED, cb, False, (), "2026-12-19T12:00:00+00:00"))

            plan = prioritize_with_advisory_knowledge(
                [s1, s2],
                _empty_matrix(),
                project_store=pstore,
                expected_project_id=pid,
                project_overlay=ov,
                query_text="DELETE",
                framework_tags=("fastapi",),
            )
            self.assertEqual(plan.ranked_scenarios[0].scenario_id, "SCN-B")
            self.assertTrue(all(h.hypothesis_only for h in plan.advisory_hints))
            hint_ids = {h.knowledge_id for h in plan.advisory_hints}
            self.assertIn("ki-ok", hint_ids)
            self.assertNotIn("ki-rej", hint_ids)

            plan_no_ov = prioritize_with_advisory_knowledge(
                [s1], _empty_matrix(), project_store=pstore, expected_project_id=pid, query_text="DELETE"
            )
            self.assertTrue(any("overlay unavailable" in w for w in plan_no_ov.warnings))


if __name__ == "__main__":
    unittest.main()
