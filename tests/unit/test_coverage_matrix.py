"""Unit tests for M18.5 deterministic Requirement-to-Evidence Coverage Matrix."""

from __future__ import annotations

from types import SimpleNamespace
import unittest

from featureguard.coverage import (
    AssertionStrength,
    CoverageGapKind,
    CoverageStatus,
    EvidenceLayer,
    EvidenceSufficiency,
    build_coverage_matrix,
    deserialize_coverage_matrix,
    serialize_coverage_matrix,
)
from featureguard.models import ExecutionTrace, StepObservation
from featureguard.oracle.models import (
    AssertionKind,
    AssertionResult,
    EvidenceCitation,
    ImplementationStatus,
    OracleAssertion,
    OracleMapping,
    OracleVerdictKind,
    RequirementBinding,
    RequirementVerificationResult,
    SequenceStepScope,
    VerificationReport,
)
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)


def _req(rid: str, outcome_count: int = 2) -> AtomicRequirement:
    sp = SourceSpan(0, 6, 1, 1, "action")
    outcomes = tuple(
        ProvenancedClaim(f"outcome {i}", ProvenanceKind.EXPLICIT, sp)
        for i in range(outcome_count)
    )
    return AtomicRequirement(
        requirement_id=rid,
        title=f"Req {rid}",
        actor=None,
        preconditions=(),
        action=ProvenancedClaim("do action", ProvenanceKind.EXPLICIT, sp),
        expected_outcomes=outcomes,
        constraints=(),
        invariants=(),
        source_span=sp,
        status=RequirementStatus.CLEAR,
        ambiguities=(),
    )


def _report(
    req_results: tuple[RequirementVerificationResult, ...],
    *,
    seq_ids: tuple[str, ...] = ("SEQ-1",),
) -> VerificationReport:
    return VerificationReport(
        report_id="rep-1",
        spec_id="SPEC-1",
        original_text_sha256="a" * 64,
        normalized_text_sha256="a" * 64,
        run_id="run-1",
        requirement_results=req_results,
        global_invariant_results=(),
        overall_verdict=OracleVerdictKind.PASS,
        counts_by_verdict={"pass": len(req_results)},
        trace_sequence_ids=seq_ids,
    )


class TestCoverageMatrix(unittest.TestCase):
    def test_strong_assertion_on_one_of_three_claims_stays_partial_and_m4_pass_preserved(self) -> None:
        spec = ExpectedBehaviourSpec("SPEC-1", "a" * 64, "a" * 64, (_req("REQ-001", outcome_count=3),))
        ast_strong = OracleAssertion(
            "A-1", "expected_outcomes[0]", "SEQ-1", "s1",
            AssertionKind.JSON_FIELD_EQUALS, requirement_id="REQ-001", json_path="$.status", expected="ok",
        )
        mapping = OracleMapping(
            spec_id="SPEC-1",
            bindings=(RequirementBinding("REQ-001", (SequenceStepScope("SEQ-1", ("s1",)),), target_assertions=(ast_strong,)),),
        )
        ar = AssertionResult(
            "A-1", "expected_outcomes[0]", OracleVerdictKind.PASS, "Matched.",
            evidence=EvidenceCitation("SEQ-1", "s1", status_code=200),
        )
        rr = RequirementVerificationResult(
            "REQ-001", "Req REQ-001", RequirementStatus.CLEAR, OracleVerdictKind.PASS,
            ImplementationStatus.IMPLEMENTED, 3, 0, target_assertion_results=(ar,),
        )
        matrix = build_coverage_matrix(spec, _report((rr,)), oracle_mapping=mapping)
        r = matrix.requirements[0]
        self.assertEqual(r.m4_verdict, "pass")
        self.assertEqual(r.m4_implementation_status, "implemented")
        self.assertEqual(r.evidence_sufficiency, EvidenceSufficiency.PARTIAL)
        self.assertEqual(r.strong_assertion_count, 1)
        self.assertEqual(sum(1 for c in r.claims if c.status is CoverageStatus.UNEXERCISED), 2)
        self.assertEqual(deserialize_coverage_matrix(serialize_coverage_matrix(matrix)), matrix)

    def test_static_only_and_unexecuted_scenarios_never_count_as_runtime_coverage(self) -> None:
        spec = ExpectedBehaviourSpec("SPEC-1", "a" * 64, "a" * 64, (_req("REQ-002", outcome_count=1),))
        static_rep = SimpleNamespace(assessments=(SimpleNamespace(requirement_id="REQ-002"),))
        unexec_scn = SimpleNamespace(scenario_id="SCN-UNEXEC")
        matrix = build_coverage_matrix(
            spec,
            _report((), seq_ids=()),
            static_evidence_report=static_rep,
            planned_scenarios=(unexec_scn,),
        )
        self.assertEqual(matrix.requirements[0].evidence_sufficiency, EvidenceSufficiency.UNEXERCISED)
        gap_kinds = {g.kind for g in matrix.gaps}
        self.assertIn(CoverageGapKind.STATIC_ONLY_PATH, gap_kinds)
        self.assertIn(CoverageGapKind.UNEXERCISED_TRANSITION, gap_kinds)
        static_gap = next(g for g in matrix.gaps if g.kind is CoverageGapKind.STATIC_ONLY_PATH)
        self.assertEqual(static_gap.evidence_layer, EvidenceLayer.STATIC_ADVISORY)

    def test_redacted_evidence_and_weak_typed_claim_and_spec_mismatch(self) -> None:
        spec = ExpectedBehaviourSpec("SPEC-1", "a" * 64, "a" * 64, (_req("REQ-003", outcome_count=1),))
        ar_red = AssertionResult(
            "A-R", "expected_outcomes[0]", OracleVerdictKind.INSUFFICIENT_EVIDENCE, "Redacted.",
            evidence=EvidenceCitation("SEQ-1", "s1", status_code=200),
            redacted_placeholder_observed=True,
        )
        rr_red = RequirementVerificationResult(
            "REQ-003", "Req REQ-003", RequirementStatus.CLEAR, OracleVerdictKind.INSUFFICIENT_EVIDENCE,
            ImplementationStatus.UNVERIFIED, 1, 0, target_assertion_results=(ar_red,),
        )
        m_red = build_coverage_matrix(spec, _report((rr_red,)))
        self.assertEqual(m_red.requirements[0].evidence_sufficiency, EvidenceSufficiency.INSUFFICIENT)
        self.assertIn(CoverageGapKind.REDACTED_EVIDENCE, {g.kind for g in m_red.gaps})

        # Weak assertion on mutation claim -> PARTIAL
        ast_w = OracleAssertion("A-W", "expected_outcomes[0]", "SEQ-1", "s1", AssertionKind.HTTP_STATUS, requirement_id="REQ-003", expected=204)
        bad_map = OracleMapping("OTHER-SPEC", (RequirementBinding("REQ-003", (SequenceStepScope("SEQ-1", ("s1",)),), target_assertions=(ast_w,)),))
        good_map = OracleMapping("SPEC-1", (RequirementBinding("REQ-003", (SequenceStepScope("SEQ-1", ("s1",)),), target_assertions=(ast_w,)),))
        ar_w = AssertionResult("A-W", "expected_outcomes[0]", OracleVerdictKind.PASS, "204.", evidence=EvidenceCitation("SEQ-1", "s1", status_code=204))
        rr_w = RequirementVerificationResult("REQ-003", "Req REQ-003", RequirementStatus.CLEAR, OracleVerdictKind.PASS, ImplementationStatus.IMPLEMENTED, 1, 0, target_assertion_results=(ar_w,))
        tr = ExecutionTrace("SEQ-1", [StepObservation("s1", "DELETE /x", status_code=204)])

        m_mismatch = build_coverage_matrix(spec, _report((rr_w,)), oracle_mapping=bad_map, traces=[tr])
        self.assertTrue(any("differs from spec.spec_id" in w for w in m_mismatch.warnings))

        m_weak = build_coverage_matrix(
            spec, _report((rr_w,)), oracle_mapping=good_map, traces=[tr], claim_kinds={"expected_outcomes[0]": "mutation"}
        )
        self.assertEqual(m_weak.requirements[0].evidence_sufficiency, EvidenceSufficiency.PARTIAL)
        self.assertEqual(m_weak.requirements[0].claims[0].strongest_assertion, AssertionStrength.WEAK)
        self.assertIn(CoverageGapKind.WEAK_ASSERTION_ONLY, {g.kind for g in m_weak.gaps})


if __name__ == "__main__":
    unittest.main()
