"""Unit tests for M21.1 immutable verification diff models and classification rules."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import unittest

from featureguard.coverage import (
    AssertionStrength,
    AssertionStrengthDiff,
    CoverageChangeKind,
    CoverageStatus,
    EvidenceSufficiency,
    RequirementCoverageDiff,
    RequirementVerdictDiff,
    RunComparisonIdentity,
    StrengthTransitionKind,
    VerdictTransitionKind,
    VerificationDiffReport,
    classify_coverage_change,
    classify_strength_transition,
    classify_verdict_transition,
    deserialize_verification_diff,
    detect_duplicate_ids,
    serialize_verification_diff,
)
from featureguard.oracle.models import OracleVerdictKind

_HASH_A = "a" * 64
_HASH_B = "b" * 64
_HASH_C = "c" * 64


class TestVerificationDiffModels(unittest.TestCase):
    def test_verdict_transitions_preserve_distinct_states(self) -> None:
        self.assertEqual(
            classify_verdict_transition(OracleVerdictKind.PASS, OracleVerdictKind.FAIL),
            VerdictTransitionKind.PASS_TO_FAIL,
        )
        self.assertEqual(
            classify_verdict_transition(OracleVerdictKind.FAIL, OracleVerdictKind.PASS),
            VerdictTransitionKind.FAIL_TO_PASS,
        )
        self.assertEqual(
            classify_verdict_transition(OracleVerdictKind.PASS, OracleVerdictKind.PASS),
            VerdictTransitionKind.UNCHANGED,
        )
        self.assertEqual(
            classify_verdict_transition(OracleVerdictKind.PASS, OracleVerdictKind.INSUFFICIENT_EVIDENCE),
            VerdictTransitionKind.OTHER_CHANGE,
        )
        self.assertEqual(
            classify_verdict_transition(None, OracleVerdictKind.PASS),
            VerdictTransitionKind.NEW,
        )
        self.assertEqual(
            classify_verdict_transition(OracleVerdictKind.PASS, None),
            VerdictTransitionKind.REMOVED,
        )
        self.assertEqual(
            classify_verdict_transition(None, None),
            VerdictTransitionKind.UNAVAILABLE,
        )
        # Non-comparable inventories never fabricate NEW or REMOVED
        self.assertEqual(
            classify_verdict_transition(None, OracleVerdictKind.PASS, inventories_comparable=False),
            VerdictTransitionKind.UNAVAILABLE,
        )
        self.assertEqual(
            classify_verdict_transition(OracleVerdictKind.FAIL, None, inventories_comparable=False),
            VerdictTransitionKind.UNAVAILABLE,
        )

    def test_strength_transitions_and_missing_sidecars(self) -> None:
        self.assertEqual(
            classify_strength_transition(AssertionStrength.WEAK, AssertionStrength.STRONG),
            StrengthTransitionKind.STRONGER,
        )
        self.assertEqual(
            classify_strength_transition(AssertionStrength.STRONG, AssertionStrength.MODERATE),
            StrengthTransitionKind.WEAKER,
        )
        self.assertEqual(
            classify_strength_transition(AssertionStrength.MODERATE, AssertionStrength.MODERATE),
            StrengthTransitionKind.UNCHANGED,
        )
        self.assertEqual(
            classify_strength_transition(None, AssertionStrength.STRONG),
            StrengthTransitionKind.NEW,
        )
        self.assertEqual(
            classify_strength_transition(AssertionStrength.WEAK, None),
            StrengthTransitionKind.REMOVED,
        )
        self.assertEqual(
            classify_strength_transition(None, None),
            StrengthTransitionKind.UNAVAILABLE,
        )
        # Missing M19 sidecars force UNAVAILABLE
        self.assertEqual(
            classify_strength_transition(
                AssertionStrength.WEAK, AssertionStrength.STRONG, sidecars_available=False
            ),
            StrengthTransitionKind.UNAVAILABLE,
        )
        # Incomplete inventories never fabricate REMOVED
        self.assertEqual(
            classify_strength_transition(
                AssertionStrength.STRONG, None, inventories_comparable=False
            ),
            StrengthTransitionKind.UNAVAILABLE,
        )

    def test_coverage_changes_and_missing_coverage(self) -> None:
        self.assertEqual(
            classify_coverage_change(CoverageStatus.UNEXERCISED, CoverageStatus.COVERED),
            CoverageChangeKind.NEWLY_COVERED,
        )
        self.assertEqual(
            classify_coverage_change(CoverageStatus.COVERED, CoverageStatus.PARTIAL),
            CoverageChangeKind.COVERAGE_LOST,
        )
        self.assertEqual(
            classify_coverage_change(CoverageStatus.COVERED, CoverageStatus.COVERED),
            CoverageChangeKind.UNCHANGED,
        )
        self.assertEqual(
            classify_coverage_change(
                CoverageStatus.COVERED,
                CoverageStatus.COVERED,
                baseline_sufficiency=EvidenceSufficiency.PARTIAL,
                candidate_sufficiency=EvidenceSufficiency.SUFFICIENT,
            ),
            CoverageChangeKind.SUFFICIENCY_GAINED,
        )
        self.assertEqual(
            classify_coverage_change(
                CoverageStatus.COVERED,
                CoverageStatus.COVERED,
                baseline_sufficiency=EvidenceSufficiency.SUFFICIENT,
                candidate_sufficiency=EvidenceSufficiency.INSUFFICIENT,
            ),
            CoverageChangeKind.SUFFICIENCY_LOST,
        )
        self.assertEqual(
            classify_coverage_change(
                CoverageStatus.COVERED, CoverageStatus.COVERED, coverage_available=False
            ),
            CoverageChangeKind.UNAVAILABLE,
        )
        self.assertEqual(
            classify_coverage_change(CoverageStatus.UNKNOWN, CoverageStatus.COVERED),
            CoverageChangeKind.UNAVAILABLE,
        )

    def test_incompatible_specs_fail_closed_and_duplicate_ids_detected(self) -> None:
        with self.assertRaises(ValueError):
            RunComparisonIdentity(
                baseline_run_id="run-1",
                candidate_run_id="run-2",
                baseline_spec_id="spec-a",
                candidate_spec_id="spec-b",
            )
        with self.assertRaises(ValueError):
            RunComparisonIdentity(
                baseline_run_id="run-1",
                candidate_run_id="run-2",
                baseline_spec_hashes=(_HASH_A, _HASH_B),
                candidate_spec_hashes=(_HASH_A, _HASH_C),
            )
        self.assertEqual(
            detect_duplicate_ids(["REQ-002", "REQ-001", "REQ-002", "REQ-003", "REQ-001"]),
            ("REQ-001", "REQ-002"),
        )

    def test_report_ordering_immutability_derived_summary_and_round_trip(self) -> None:
        identity = RunComparisonIdentity(
            baseline_run_id="run-01",
            candidate_run_id="run-02",
            spec_id="students-spec",
            baseline_spec_id="students-spec",
            candidate_spec_id="students-spec",
            baseline_spec_hashes=(_HASH_A, _HASH_B),
            candidate_spec_hashes=(_HASH_A, _HASH_B),
        )
        v_diffs = (
            RequirementVerdictDiff(
                requirement_id="REQ-002",
                baseline_verdict=OracleVerdictKind.PASS,
                candidate_verdict=OracleVerdictKind.FAIL,
                transition=VerdictTransitionKind.PASS_TO_FAIL,
            ),
            RequirementVerdictDiff(
                requirement_id="REQ-001",
                baseline_verdict=OracleVerdictKind.FAIL,
                candidate_verdict=OracleVerdictKind.PASS,
                transition=VerdictTransitionKind.FAIL_TO_PASS,
            ),
        )
        s_diffs = (
            AssertionStrengthDiff(
                assertion_id="asrt-2",
                requirement_id="REQ-002",
                baseline_strength=AssertionStrength.STRONG,
                candidate_strength=AssertionStrength.WEAK,
                transition=StrengthTransitionKind.WEAKER,
            ),
            AssertionStrengthDiff(
                assertion_id="asrt-1",
                requirement_id="REQ-001",
                baseline_strength=AssertionStrength.WEAK,
                candidate_strength=AssertionStrength.STRONG,
                transition=StrengthTransitionKind.STRONGER,
            ),
        )
        c_diffs = (
            RequirementCoverageDiff(
                requirement_id="REQ-002",
                baseline_status=CoverageStatus.COVERED,
                candidate_status=CoverageStatus.PARTIAL,
                baseline_sufficiency=EvidenceSufficiency.SUFFICIENT,
                candidate_sufficiency=EvidenceSufficiency.PARTIAL,
                change=CoverageChangeKind.COVERAGE_LOST,
            ),
            RequirementCoverageDiff(
                requirement_id="REQ-001",
                baseline_status=CoverageStatus.UNEXERCISED,
                candidate_status=CoverageStatus.COVERED,
                baseline_sufficiency=EvidenceSufficiency.UNEXERCISED,
                candidate_sufficiency=EvidenceSufficiency.SUFFICIENT,
                change=CoverageChangeKind.NEWLY_COVERED,
            ),
        )

        report = VerificationDiffReport(
            identity=identity,
            verdict_diffs=v_diffs,
            strength_diffs=s_diffs,
            coverage_diffs=c_diffs,
        )
        # Deterministic ordering
        self.assertEqual([d.requirement_id for d in report.verdict_diffs], ["REQ-001", "REQ-002"])
        self.assertEqual([d.assertion_id for d in report.strength_diffs], ["asrt-1", "asrt-2"])
        self.assertEqual([d.requirement_id for d in report.coverage_diffs], ["REQ-001", "REQ-002"])

        # Derived summary
        summary = report.summary
        self.assertEqual(summary.verdict_regressions, 1)
        self.assertEqual(summary.verdict_improvements, 1)
        self.assertEqual(summary.strength_regressions, 1)
        self.assertEqual(summary.strength_improvements, 1)
        self.assertEqual(summary.coverage_gains, 1)
        self.assertEqual(summary.coverage_losses, 1)

        # Immutability
        with self.assertRaises(FrozenInstanceError):
            report.sidecars_available = False  # type: ignore[misc]

        # Serialization round trip & tamper detection
        ser = serialize_verification_diff(report)
        reloaded = deserialize_verification_diff(ser)
        self.assertEqual(serialize_verification_diff(reloaded), ser)

        tampered = dict(ser, warnings=["injected"])
        with self.assertRaises(ValueError):
            deserialize_verification_diff(tampered)


if __name__ == "__main__":
    unittest.main()
