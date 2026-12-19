"""Unit tests for M11.6 DiagnosticsService."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from featureguard.diagnostics import ReproductionApproval, ReproductionStatus
from featureguard.oracle.models import (
    AssertionResult,
    EvidenceCitation,
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.orchestrator import WorkflowStatus
from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    CandidateService,
    DiagnosticsService,
    ServiceNotFoundError,
    ServiceValidationError,
    serialize_run_record,
    serialize_spec,
)
from featureguard.services.models import RunRecord

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_spec(spec_id: str, action: str) -> ExpectedBehaviourSpec:
    digest = hashlib.sha256(spec_id.encode("utf-8")).hexdigest()
    sp = SourceSpan(0, len(action), 1, 1, action)
    req = AtomicRequirement(
        requirement_id="REQ-004",
        title="Delete student",
        actor=None,
        preconditions=(),
        action=ProvenancedClaim(action, ProvenanceKind.EXPLICIT, sp),
        expected_outcomes=(ProvenancedClaim("Returns HTTP 204", ProvenanceKind.EXPLICIT, sp),),
        constraints=(),
        invariants=(),
        source_span=sp,
        status=RequirementStatus.CLEAR,
    )
    return ExpectedBehaviourSpec(
        spec_id=spec_id,
        original_text_sha256=digest,
        normalized_text_sha256=digest,
        requirements=(req,),
    )


def _save_run(proj: Path, run_name: str, wf_id: str, spec: ExpectedBehaviourSpec, verdict: OracleVerdictKind) -> None:
    report = VerificationReport(
        report_id=f"VR-{wf_id}",
        spec_id=spec.spec_id,
        original_text_sha256=spec.original_text_sha256,
        normalized_text_sha256=spec.normalized_text_sha256,
        run_id=f"RUN-{wf_id}",
        requirement_results=(
            RequirementVerificationResult(
                requirement_id="REQ-004",
                title="Delete student",
                spec_status=RequirementStatus.CLEAR,
                verdict=verdict,
                implementation_status=(
                    ImplementationStatus.MISSING
                    if verdict == OracleVerdictKind.FAIL
                    else ImplementationStatus.IMPLEMENTED
                ),
                authoritative_claim_count=1,
                non_authoritative_claim_count=0,
                target_assertion_results=(
                    AssertionResult(
                        assertion_id="A-DEL",
                        claim_ref="REQ-004.action",
                        verdict=verdict,
                        reason="obs",
                        evidence=EvidenceCitation(
                            sequence_id="SEQ-1",
                            status_code=200 if verdict == OracleVerdictKind.FAIL else 204,
                            detail="Authorization: Bearer SERVICE_CANARY_TOKEN_111",
                        ),
                    ),
                ),
            ),
        ),
        global_invariant_results=(),
        overall_verdict=verdict,
        counts_by_verdict={verdict.value: 1},
    )
    rec = RunRecord(
        workflow_id=wf_id,
        project_id="proj-diag",
        status=WorkflowStatus.COMPLETED,
        spec_id=spec.spec_id,
        spec_hashes=(spec.original_text_sha256, spec.normalized_text_sha256),
        verification_report=report,
    )
    save_artifact(
        proj,
        ArtifactCategory.RUNS,
        run_name,
        serialize_run_record(rec),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
    )


class TestDiagnosticsService:
    def test_full_lifecycle_persistence_redaction_and_staleness(self, tmp_path: Path) -> None:
        proj = tmp_path / "proj"
        create_project(proj, "DiagSvcDemo")
        spec = _make_spec("SPEC-SM", "delete existing student by id receiving 204")
        save_artifact(
            proj,
            ArtifactCategory.REQUIREMENTS,
            "spec",
            serialize_spec(spec),
            schema_version=DOMAIN_SERIALIZATION_VERSION,
        )
        _save_run(proj, "run_fail", "wf-fail", spec, OracleVerdictKind.FAIL)
        _save_run(proj, "run_pass", "wf-pass", spec, OracleVerdictKind.PASS)

        svc = DiagnosticsService()
        fc = svc.capture_from_run(proj, "run_fail")
        assert svc.list_failure_cases(proj) == (fc.failure_case_id,)
        loaded = svc.load_failure_case(proj, fc.failure_case_id)
        assert loaded == fc
        assert "SERVICE_CANARY_TOKEN_111" not in repr(loaded)

        # Path traversal rejected
        with pytest.raises(ServiceValidationError):
            svc.load_failure_case(proj, "../escape")

        # Missing case rejected
        with pytest.raises(ServiceNotFoundError):
            svc.load_failure_case(proj, "fc-does-not-exist")

        # Corrupt artifact rejected explicitly
        bad_path = proj / "artifacts" / "diagnostics" / "failures" / "fc-corrupt.json"
        bad_path.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(ServiceValidationError, match="Corrupt"):
            svc.load_failure_case(proj, "fc-corrupt")

        # Localize & build workflow against imperfect Student Management example
        imperfect_root = (
            REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app"
        )
        if imperfect_root.is_dir():
            wf = svc.build_workflow(
                proj,
                fc.failure_case_id,
                source_root=imperfect_root,
                spec_name="spec",
            )
            md_path, md_text = svc.export_workflow_markdown(wf, tmp_path / "wf.md")
            assert md_path.is_file()
            assert "ImperfectStudentStore.delete_student" in md_text
            assert "SERVICE_CANARY_TOKEN_111" not in md_text

        # Compare runs (FAIL -> PASS)
        cmp_rep = svc.compare_runs(proj, fc.failure_case_id, "run_fail", "run_pass")
        assert cmp_rep.resolved_requirement_ids == ("REQ-004",)

        # Independent staleness check: modify CandidateConfig after prepare_reproduction_request
        cand_svc = CandidateService()
        cand_svc.create_candidate(proj, "cand1", target_base_url="http://127.0.0.1:8002")
        req = svc.prepare_reproduction_request(
            proj,
            fc.failure_case_id,
            target_base_url="http://127.0.0.1:8002",
            http_methods=("DELETE",),
            candidate_config_name="cand1",
            spec_name="spec",
        )
        appr = ReproductionApproval(
            approval_id="APPR-1",
            request_id=req.request_id,
            request_sha256=req.request_sha256,
            approved_by="dev",
            approved=True,
        )
        # Mutate candidate config -> live state fingerprint changes!
        cand_svc.set_env_reference(proj, "cand1", "api_token", "env:NEW_TOKEN")
        repro_res = svc.execute_reproduction(
            proj,
            req,
            approval=appr,
            candidate_config_name="cand1",
            spec_name="spec",
        )
        assert repro_res.status == ReproductionStatus.BLOCKED_STALE
        assert repro_res.executed is False
