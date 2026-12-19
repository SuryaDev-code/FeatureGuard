"""Unit and benchmark tests for M11.3 Intelligent Fault Localization."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from featureguard.code_intel import analyze_codebase_deep
from featureguard.diagnostics import (
    FAULT_LOCALIZATION_SCHEMA_VERSION,
    DiagnosticLimits,
    EvidenceGapKind,
    FaultEvidenceTier,
    FaultLocalizationReport,
    capture_failure_case,
    localize_faults,
)
from featureguard.oracle.models import (
    AssertionResult,
    EvidenceCitation,
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.orchestrator import WorkflowStatus
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.services.models import RunRecord

REPO_ROOT = Path(__file__).resolve().parents[2]
_SHA = "4" * 64


def _make_spec(spec_id: str, reqs: tuple[tuple[str, str, str], ...]) -> ExpectedBehaviourSpec:
    digest = hashlib.sha256(spec_id.encode("utf-8")).hexdigest()
    atoms = []
    for rid, title, action in reqs:
        sp = SourceSpan(0, len(action), 1, 1, action)
        atoms.append(
            AtomicRequirement(
                requirement_id=rid,
                title=title,
                actor=None,
                preconditions=(),
                action=ProvenancedClaim(action, ProvenanceKind.EXPLICIT, sp),
                expected_outcomes=(),
                constraints=(),
                invariants=(),
                source_span=sp,
                status=RequirementStatus.CLEAR,
            )
        )
    return ExpectedBehaviourSpec(
        spec_id=spec_id,
        original_text_sha256=digest,
        normalized_text_sha256=digest,
        requirements=tuple(atoms),
    )


def _make_failed_case(req_id: str, detail: str = "Expected 204 got 404", status_code: int = 404):
    report = VerificationReport(
        report_id="VR-LOC",
        spec_id="SPEC-LOC",
        original_text_sha256=_SHA,
        normalized_text_sha256=_SHA,
        run_id="RUN-LOC",
        requirement_results=(
            RequirementVerificationResult(
                requirement_id=req_id,
                title="Failed req",
                spec_status=RequirementStatus.CLEAR,
                verdict=OracleVerdictKind.FAIL,
                implementation_status=ImplementationStatus.MISSING,
                authoritative_claim_count=1,
                non_authoritative_claim_count=0,
                target_assertion_results=(
                    AssertionResult(
                        assertion_id="A-1",
                        claim_ref=f"{req_id}.action",
                        verdict=OracleVerdictKind.FAIL,
                        reason=detail,
                        evidence=EvidenceCitation(
                            sequence_id="SEQ-1",
                            step_id="STEP-1",
                            status_code=status_code,
                            detail=detail,
                        ),
                    ),
                ),
            ),
        ),
        global_invariant_results=(),
        overall_verdict=OracleVerdictKind.FAIL,
        counts_by_verdict={"fail": 1},
    )
    rec = RunRecord(
        workflow_id="wf-loc",
        project_id="proj-loc",
        status=WorkflowStatus.COMPLETED,
        spec_id="SPEC-LOC",
        spec_hashes=(_SHA, _SHA),
        candidate_config_fingerprint=_SHA,
        approval_fingerprint=_SHA,
        verification_report=report,
    )
    return capture_failure_case(rec)


class TestFaultLocalizerCore:
    def test_without_deep_analysis_and_no_fabricated_locations(self) -> None:
        fc = _make_failed_case("REQ-001")
        rep = localize_faults(fc, deep_analysis=None)
        assert isinstance(rep, FaultLocalizationReport)
        assert rep.schema_version == FAULT_LOCALIZATION_SCHEMA_VERSION
        assert rep.is_complete is False

        assess = rep.assessment_for_requirement("REQ-001")
        assert assess is not None
        assert len(assess.candidates) == 1
        cand = assess.candidates[0]
        assert cand.tier == FaultEvidenceTier.DIRECT_RUNTIME_FAILURE
        assert cand.relative_path == ""
        assert cand.line_start is None
        assert cand.symbol_id is None
        gap_kinds = {g.kind for g in assess.gaps}
        assert EvidenceGapKind.NO_DEEP_ANALYSIS in gap_kinds
        assert EvidenceGapKind.MISSING_EXECUTION_TRACE in gap_kinds

        with pytest.raises(AttributeError):
            rep.is_complete = True  # type: ignore[misc]

    def test_determinism_root_independence_cycles_and_limits(self, tmp_path: Path) -> None:
        dir_a = tmp_path / "a"
        dir_b = tmp_path / "b"
        code = """
raise RuntimeError("MUST NOT EXECUTE")

def delete_order(order_id: str, unknown) -> int:
    _ = unknown.dyn()
    return helper(order_id)

def helper(order_id: str) -> int:
    return delete_order(order_id, None)
"""
        for root in (dir_a, dir_b):
            target = root / "svc.py"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(code, encoding="utf-8")

        spec = _make_spec("SPEC-LOC", (("REQ-001", "Delete order", "delete existing order"),))
        deep_a = analyze_codebase_deep(dir_a, spec=spec)
        deep_b = analyze_codebase_deep(dir_b, spec=spec)
        fc = _make_failed_case("REQ-001")

        rep_a = localize_faults(fc, deep_analysis=deep_a)
        rep_b = localize_faults(fc, deep_analysis=deep_b)
        assert rep_a.report_sha256 == rep_b.report_sha256
        assert rep_a.to_dict() == rep_b.to_dict()

        assess = rep_a.assessment_for_requirement("REQ-001")
        assert assess is not None
        assert any(g.kind == EvidenceGapKind.UNRESOLVED_DYNAMIC_CALL for g in assess.gaps)

        capped = localize_faults(
            fc,
            deep_analysis=deep_a,
            limits=DiagnosticLimits(max_candidates_per_req=1, max_localization_depth=1),
        )
        assert capped.truncated is True
        c_assess = capped.assessment_for_requirement("REQ-001")
        assert c_assess is not None
        assert len(c_assess.candidates) == 1

    def test_secret_canary_redaction_in_localization(self) -> None:
        canary = "LOC_CANARY_SECRET_999"
        fc = _make_failed_case("REQ-001", detail=f"Authorization: Bearer {canary}")
        rep = localize_faults(fc)
        assert canary not in json.dumps(rep.to_dict())


class TestStudentManagementLocalizationBenchmark:
    def test_imperfect_delete_student_localized_without_missing_mut_on_complete(self) -> None:
        complete_root = REPO_ROOT / "examples" / "student_management" / "complete" / "app"
        imperfect_root = (
            REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app"
        )
        if not complete_root.is_dir() or not imperfect_root.is_dir():
            return

        spec = _make_spec(
            "SPEC-SM",
            (("REQ-004", "Delete student", "delete existing student by id receiving 204"),),
        )
        c_deep = analyze_codebase_deep(complete_root, spec=spec)
        i_deep = analyze_codebase_deep(imperfect_root, spec=spec)
        fc = _make_failed_case("REQ-004", detail="Deleted student still returned 200", status_code=200)

        c_rep = localize_faults(fc, deep_analysis=c_deep)
        i_rep = localize_faults(fc, deep_analysis=i_deep)

        c_assess = c_rep.assessment_for_requirement("REQ-004")
        i_assess = i_rep.assessment_for_requirement("REQ-004")
        assert c_assess is not None and i_assess is not None

        assert not any(g.kind == EvidenceGapKind.MISSING_STATE_MUTATION for g in c_assess.gaps)
        assert any(g.kind == EvidenceGapKind.MISSING_STATE_MUTATION for g in i_assess.gaps)
        assert any(
            c.symbol_id is not None
            and "ImperfectStudentStore.delete_student" in c.symbol_id
            and c.tier == FaultEvidenceTier.STRUCTURALLY_SUPPORTED
            and "Read-only" in " ".join(c.reasons)
            for c in i_assess.candidates
        )
        # Ensure no absolute machine paths leaked into candidate relative paths
        for c in i_assess.candidates:
            assert ":\\" not in c.relative_path
            assert not c.relative_path.startswith("/")
