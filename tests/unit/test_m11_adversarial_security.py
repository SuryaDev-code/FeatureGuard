"""Adversarial security, authorization, and integrity tests for M11.7."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from featureguard.code_intel import ScannerLimits, analyze_codebase_deep
from featureguard.diagnostics import (
    ReproductionApproval,
    ReproductionStatus,
    capture_failure_case,
    compare_failure_runs,
    deserialize_failure_case,
    generate_diagnostic_workflow,
    localize_faults,
    prepare_reproduction,
    render_diagnostic_workflow_markdown,
    reproduce_failure,
    serialize_diagnostic_workflow,
    serialize_failure_case,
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
    DiagnosticsService,
    ServiceValidationError,
    serialize_run_record,
)
from featureguard.services.models import RunRecord

_SHA_1 = "1" * 64
_SHA_2 = "2" * 64


def _make_failed_record(detail: str = "obs") -> tuple[RunRecord, VerificationReport]:
    vr = VerificationReport(
        report_id="VR-ADV",
        spec_id="SPEC-ADV",
        original_text_sha256=_SHA_1,
        normalized_text_sha256=_SHA_1,
        run_id="RUN-ADV",
        requirement_results=(
            RequirementVerificationResult(
                requirement_id="REQ-001",
                title="Adv req",
                spec_status=RequirementStatus.CLEAR,
                verdict=OracleVerdictKind.FAIL,
                implementation_status=ImplementationStatus.MISSING,
                authoritative_claim_count=1,
                non_authoritative_claim_count=0,
                target_assertion_results=(
                    AssertionResult(
                        assertion_id="A-1",
                        claim_ref="REQ-001.action",
                        verdict=OracleVerdictKind.FAIL,
                        reason=detail,
                        evidence=EvidenceCitation(
                            sequence_id="SEQ-1",
                            status_code=401,
                            detail=detail,
                            error=detail,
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
        workflow_id="wf-adv",
        project_id="proj-adv",
        status=WorkflowStatus.COMPLETED,
        spec_id="SPEC-ADV",
        spec_hashes=(_SHA_1, _SHA_1),
        candidate_config_fingerprint=_SHA_1,
        approval_fingerprint=_SHA_2,
        verification_report=vr,
    )
    return rec, vr


class TestReproductionAuthorizationHardening:
    def test_tampered_target_url_methods_and_forged_approval_flag_blocked(self) -> None:
        rec, _ = _make_failed_record()
        fc = capture_failure_case(rec, binding_fingerprint=_SHA_2)
        req = prepare_reproduction(
            fc, target_base_url="http://127.0.0.1:8001", http_methods=("GET",)
        )
        appr = ReproductionApproval(
            approval_id="APPR-1",
            request_id=req.request_id,
            request_sha256=req.request_sha256,
            approved_by="dev",
            approved=True,
            expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        )
        mock_svc = MagicMock()

        # 1. Swap target_base_url while retaining old request_sha256
        tampered_url = dataclasses.replace(req, target_base_url="http://127.0.0.1:9999")
        r1 = reproduce_failure(
            tampered_url, approval=appr, verification_service=mock_svc, project_root="."
        )
        assert r1.status == ReproductionStatus.BLOCKED_STALE
        assert r1.executed is False
        assert r1.diagnostics[0].code == "REQUEST_INTEGRITY_MISMATCH"

        # 2. Escalate GET -> DELETE while retaining old request_sha256
        tampered_method = dataclasses.replace(req, http_methods=("DELETE",))
        r2 = reproduce_failure(
            tampered_method, approval=appr, verification_service=mock_svc, project_root="."
        )
        assert r2.status == ReproductionStatus.BLOCKED_STALE
        assert r2.executed is False

        # 3. Forge requires_explicit_approval=False on a valid DELETE request with approval=None
        del_req = prepare_reproduction(
            fc, target_base_url="http://127.0.0.1:8001", http_methods=("DELETE",)
        )
        forged_flag = dataclasses.replace(del_req, requires_explicit_approval=False)
        r3 = reproduce_failure(
            forged_flag, approval=None, verification_service=mock_svc, project_root="."
        )
        assert r3.status == ReproductionStatus.BLOCKED_STALE
        assert r3.executed is False
        mock_svc.run_verification.assert_not_called()

    def test_binding_and_approval_fingerprint_staleness_blocked(self) -> None:
        rec, _ = _make_failed_record()
        fc = capture_failure_case(rec, binding_fingerprint=_SHA_1)
        req = prepare_reproduction(
            fc, target_base_url="http://127.0.0.1:8001", http_methods=("DELETE",)
        )
        appr = ReproductionApproval(
            approval_id="APPR-1",
            request_id=req.request_id,
            request_sha256=req.request_sha256,
            approved_by="dev",
            approved=True,
        )
        mock_svc = MagicMock()

        r_bind = reproduce_failure(
            req,
            approval=appr,
            verification_service=mock_svc,
            project_root=".",
            current_binding_fingerprint=_SHA_2,
        )
        assert r_bind.status == ReproductionStatus.BLOCKED_STALE
        assert any(d.code == "STALE_BINDING_FINGERPRINT" for d in r_bind.diagnostics)

        r_appr = reproduce_failure(
            req,
            approval=appr,
            verification_service=mock_svc,
            project_root=".",
            current_approval_fingerprint=_SHA_1,
        )
        assert r_appr.status == ReproductionStatus.BLOCKED_STALE
        assert any(d.code == "STALE_APPROVAL_FINGERPRINT" for d in r_appr.diagnostics)
        mock_svc.run_verification.assert_not_called()


class TestHostileCandidateAndCanaryEndToEnd:
    def test_hostile_source_never_executed_and_bounded(self, tmp_path: Path) -> None:
        src = tmp_path / "hostile"
        src.mkdir()
        (src / "evil.py").write_text(
            "raise SystemExit('HOSTILE CODE EXECUTED')\n"
            "def boom():\n"
            "    return getattr(eval('object'), '__class__')\n",
            encoding="utf-8",
        )
        (src / "broken.py").write_text("def syntax(:\n    pass\n", encoding="utf-8")
        (src / "deep.py").write_text(
            "x = 1" + " + 1" * 80 + "\n", encoding="utf-8"
        )

        digest = hashlib.sha256(b"SPEC-ADV").hexdigest()
        sp = SourceSpan(0, 4, 1, 1, "boom")
        spec = ExpectedBehaviourSpec(
            spec_id="SPEC-ADV",
            original_text_sha256=digest,
            normalized_text_sha256=digest,
            requirements=(
                AtomicRequirement(
                    requirement_id="REQ-001",
                    title="Boom",
                    actor=None,
                    preconditions=(),
                    action=ProvenancedClaim("boom", ProvenanceKind.EXPLICIT, sp),
                    expected_outcomes=(ProvenancedClaim("returns", ProvenanceKind.EXPLICIT, sp),),
                    constraints=(),
                    invariants=(),
                    source_span=sp,
                    status=RequirementStatus.CLEAR,
                ),
            ),
        )
        deep = analyze_codebase_deep(src, spec=spec, limits=ScannerLimits(max_ast_depth=30))
        assert deep.truncated is True
        assert deep.is_complete is False

    def test_canary_secret_absent_across_entire_m11_pipeline(self) -> None:
        canary = "M11_ADV_CANARY_Z9X8C7V6"
        rec, vr = _make_failed_record(
            detail=f"Authorization: Bearer {canary}; Cookie: tok={canary}; ?api_key={canary}"
        )
        fc = capture_failure_case(rec)
        loc = localize_faults(fc)
        wf = generate_diagnostic_workflow(fc, loc)
        req = prepare_reproduction(fc, target_base_url="http://127.0.0.1:8001")
        rep = reproduce_failure(req)
        cmp_rep = compare_failure_runs(fc, vr, rep, vr)

        for blob in (
            json.dumps(serialize_failure_case(fc)),
            json.dumps(loc.to_dict()),
            json.dumps(serialize_diagnostic_workflow(wf)),
            render_diagnostic_workflow_markdown(wf),
            json.dumps(cmp_rep.to_dict()),
        ):
            assert canary not in blob

    def test_tampered_persisted_failure_case_rejected(self, tmp_path: Path) -> None:
        proj = tmp_path / "proj"
        create_project(proj, "AdvProj")
        rec, _ = _make_failed_record()
        save_artifact(
            proj,
            ArtifactCategory.RUNS,
            "run_1",
            serialize_run_record(rec),
            schema_version=DOMAIN_SERIALIZATION_VERSION,
        )
        svc = DiagnosticsService()
        fc = svc.capture_from_run(proj, "run_1")
        fc_path = proj / "artifacts" / "diagnostics" / "failures" / f"{fc.failure_case_id}.json"
        raw = json.loads(fc_path.read_text(encoding="utf-8"))
        raw["failed_requirement_ids"] = []
        fc_path.write_text(json.dumps(raw), encoding="utf-8")

        with pytest.raises(ServiceValidationError, match="mismatch"):
            svc.load_failure_case(proj, fc.failure_case_id)

        with pytest.raises(ValueError, match="Unknown"):
            bad = serialize_failure_case(fc)
            bad["extra"] = 1
            deserialize_failure_case(bad)

    def test_execute_reproduction_fails_closed_when_required_names_omitted(self, tmp_path: Path) -> None:
        proj = tmp_path / "proj"
        create_project(proj, "FailClosedProj")
        rec, _ = _make_failed_record()
        save_artifact(
            proj,
            ArtifactCategory.RUNS,
            "run_1",
            serialize_run_record(rec),
            schema_version=DOMAIN_SERIALIZATION_VERSION,
        )
        svc = DiagnosticsService()
        fc = svc.capture_from_run(proj, "run_1", binding_fingerprint=_SHA_1)
        req = prepare_reproduction(
            fc, target_base_url="http://127.0.0.1:8001", http_methods=("DELETE",)
        )
        appr = ReproductionApproval(
            approval_id="APPR-1",
            request_id=req.request_id,
            request_sha256=req.request_sha256,
            approved_by="dev",
            approved=True,
        )
        # Omitting candidate_config_name, spec_name, bindings_name, approval_name MUST fail closed
        res = svc.execute_reproduction(proj, req, approval=appr)
        assert res.status == ReproductionStatus.BLOCKED_STALE
        assert res.executed is False
        codes = {d.code for d in res.diagnostics}
        assert "MISSING_CANDIDATE_NAME" in codes
        assert "MISSING_SPEC_NAME" in codes
        assert "MISSING_BINDINGS_NAME" in codes
        assert "MISSING_APPROVAL_NAME" in codes

        # Providing a missing/deleted approval artifact also fails closed
        res_missing = svc.execute_reproduction(
            proj,
            req,
            approval=appr,
            candidate_config_name="missing_cand",
            spec_name="missing_spec",
            bindings_name="missing_bindings",
            approval_name="missing_approval",
        )
        assert res_missing.status == ReproductionStatus.BLOCKED_STALE
        assert res_missing.executed is False
        assert any(d.code == "STATE_ARTIFACT_UNAVAILABLE" for d in res_missing.diagnostics)
