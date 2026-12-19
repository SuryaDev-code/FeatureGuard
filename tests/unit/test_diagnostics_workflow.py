"""Unit and benchmark tests for M11.4 Diagnostic Workflow Generation & Rendering."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from featureguard.code_intel import analyze_codebase_deep
from featureguard.diagnostics import (
    DIAGNOSTIC_WORKFLOW_SCHEMA_VERSION,
    DiagnosticLimits,
    DiagnosticStep,
    DiagnosticWorkflow,
    WorkflowStepKind,
    capture_failure_case,
    generate_diagnostic_workflow,
    localize_faults,
    render_diagnostic_workflow_markdown,
    serialize_diagnostic_workflow,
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
_SHA = "5" * 64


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


def _make_case(wf_id: str, req_id: str, detail: str = "Expected 204 got 200"):
    report = VerificationReport(
        report_id=f"VR-{wf_id}",
        spec_id="SPEC-SM",
        original_text_sha256=_SHA,
        normalized_text_sha256=_SHA,
        run_id=f"RUN-{wf_id}",
        requirement_results=(
            RequirementVerificationResult(
                requirement_id=req_id,
                title="Delete student",
                spec_status=RequirementStatus.CLEAR,
                verdict=OracleVerdictKind.FAIL,
                implementation_status=ImplementationStatus.MISSING,
                authoritative_claim_count=1,
                non_authoritative_claim_count=0,
                target_assertion_results=(
                    AssertionResult(
                        assertion_id="A-DEL-1",
                        claim_ref=f"{req_id}.action",
                        verdict=OracleVerdictKind.FAIL,
                        reason=detail,
                        evidence=EvidenceCitation(
                            sequence_id="SEQ-1",
                            step_id="STEP-1",
                            status_code=200,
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
        workflow_id=wf_id,
        project_id="proj-wf",
        status=WorkflowStatus.COMPLETED,
        spec_id="SPEC-SM",
        spec_hashes=(_SHA, _SHA),
        candidate_config_fingerprint=_SHA,
        approval_fingerprint=_SHA,
        verification_report=report,
    )
    return capture_failure_case(rec)


class TestDiagnosticWorkflowCore:
    def test_determinism_immutability_mismatch_and_limits(self) -> None:
        fc = _make_case("wf-1", "REQ-004")
        loc = localize_faults(fc, deep_analysis=None)

        wf1 = generate_diagnostic_workflow(fc, loc)
        wf2 = generate_diagnostic_workflow(fc, loc)
        assert isinstance(wf1, DiagnosticWorkflow)
        assert wf1.schema_version == DIAGNOSTIC_WORKFLOW_SCHEMA_VERSION
        assert wf1.workflow_sha256 == wf2.workflow_sha256
        assert wf1.workflow_id == wf2.workflow_id
        assert serialize_diagnostic_workflow(wf1) == serialize_diagnostic_workflow(wf2)
        assert render_diagnostic_workflow_markdown(wf1) == render_diagnostic_workflow_markdown(wf2)

        with pytest.raises(AttributeError):
            wf1.truncated = True  # type: ignore[misc]

        with pytest.raises(ValueError, match="evidence_ref"):
            DiagnosticStep(
                step_id="s-1",
                order=1,
                kind=WorkflowStepKind.REVIEW_REQUIREMENT,
                requirement_id="REQ-004",
                title="bad",
                instruction="missing refs",
                evidence_refs=(),
            )

        with pytest.raises(ValueError, match="relative"):
            DiagnosticStep(
                step_id="s-1",
                order=1,
                kind=WorkflowStepKind.REVIEW_REQUIREMENT,
                requirement_id="REQ-004",
                title="bad",
                instruction="abs path",
                evidence_refs=("REQ-004",),
                relative_path="C:\\abs\\path.py",
            )

        other_fc = _make_case("wf-other", "REQ-004")
        with pytest.raises(ValueError, match="failure_case_id"):
            generate_diagnostic_workflow(other_fc, loc)

        capped = generate_diagnostic_workflow(
            fc, loc, limits=DiagnosticLimits(max_workflow_steps=2)
        )
        assert capped.truncated is True
        assert capped.is_complete is False
        assert len(capped.steps) == 2
        assert any(d.code == "WORKFLOW_STEP_LIMIT_EXCEEDED" for d in capped.diagnostics)

    def test_markdown_and_secret_canary_redaction(self) -> None:
        canary = "WF_CANARY_TOKEN_4242"
        fc = _make_case("wf-sec", "REQ-004", detail=f"Authorization: Bearer {canary}")
        loc = localize_faults(fc)
        wf = generate_diagnostic_workflow(fc, loc)

        as_json = json.dumps(serialize_diagnostic_workflow(wf))
        as_md = render_diagnostic_workflow_markdown(wf)
        assert canary not in as_json
        assert canary not in as_md
        assert "strictly advisory" in as_md
        assert "does not automatically repair source code" in as_md


class TestStudentManagementWorkflowBenchmark:
    def test_imperfect_vs_complete_delete_workflow(self) -> None:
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
        fc = _make_case("wf-sm", "REQ-004")

        c_deep = analyze_codebase_deep(complete_root, spec=spec)
        i_deep = analyze_codebase_deep(imperfect_root, spec=spec)

        c_wf = generate_diagnostic_workflow(fc, localize_faults(fc, deep_analysis=c_deep))
        i_wf = generate_diagnostic_workflow(fc, localize_faults(fc, deep_analysis=i_deep))

        i_md = render_diagnostic_workflow_markdown(i_wf)
        c_md = render_diagnostic_workflow_markdown(c_wf)

        assert "ImperfectStudentStore.delete_student" in i_md
        assert "missing_state_mutation" in i_md
        assert "missing_state_mutation" not in c_md
        assert "ExecutionTrace is unavailable" in i_md
        assert all(":\\" not in s.relative_path and not s.relative_path.startswith("/") for s in i_wf.steps)
