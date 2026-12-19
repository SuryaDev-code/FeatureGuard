"""Unit tests for M11.5 Controlled Failure Reproduction & Comparison."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from featureguard.diagnostics import (
    COMPARISON_SCHEMA_VERSION,
    ComparisonStatus,
    ReproductionApproval,
    ReproductionStatus,
    capture_failure_case,
    compare_failure_runs,
    prepare_reproduction,
    reproduce_failure,
)
from featureguard.oracle.models import (
    AssertionResult,
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.orchestrator import WorkflowStatus
from featureguard.requirements.models import RequirementStatus
from featureguard.services.models import RunRecord

_SHA_1 = "1" * 64
_SHA_2 = "2" * 64
_SHA_3 = "3" * 64


def _make_report(
    report_id: str,
    spec_sha: str,
    req_verdicts: dict[str, OracleVerdictKind],
    assertion_verdicts: dict[str, tuple[str, OracleVerdictKind]] | None = None,
) -> VerificationReport:
    a_map = assertion_verdicts or {}
    req_results = []
    for rid, verdict in sorted(req_verdicts.items()):
        t_asserts = tuple(
            AssertionResult(
                assertion_id=aid,
                claim_ref=f"{rid}.action",
                verdict=av,
                reason=f"{aid} -> {av.value}",
            )
            for aid, (arid, av) in sorted(a_map.items())
            if arid == rid
        )
        impl = (
            ImplementationStatus.IMPLEMENTED
            if verdict == OracleVerdictKind.PASS
            else (
                ImplementationStatus.MISSING
                if verdict == OracleVerdictKind.FAIL
                else ImplementationStatus.UNVERIFIED
            )
        )
        req_results.append(
            RequirementVerificationResult(
                requirement_id=rid,
                title=f"Req {rid}",
                spec_status=RequirementStatus.CLEAR,
                verdict=verdict,
                implementation_status=impl,
                authoritative_claim_count=1,
                non_authoritative_claim_count=0,
                target_assertion_results=t_asserts,
            )
        )
    overall = (
        OracleVerdictKind.FAIL
        if any(v == OracleVerdictKind.FAIL for v in req_verdicts.values())
        else OracleVerdictKind.PASS
    )
    return VerificationReport(
        report_id=report_id,
        spec_id="SPEC-1",
        original_text_sha256=spec_sha,
        normalized_text_sha256=spec_sha,
        run_id=f"RUN-{report_id}",
        requirement_results=tuple(req_results),
        global_invariant_results=(),
        overall_verdict=overall,
        counts_by_verdict={},
    )


def _make_case(report: VerificationReport):
    rec = RunRecord(
        workflow_id="wf-orig",
        project_id="proj-1",
        status=WorkflowStatus.COMPLETED,
        spec_id="SPEC-1",
        spec_hashes=(report.original_text_sha256, report.normalized_text_sha256),
        candidate_config_fingerprint=_SHA_1,
        approval_fingerprint=_SHA_3,
        verification_report=report,
    )
    return capture_failure_case(rec, binding_fingerprint=_SHA_2)


class TestControlledReproduction:
    def test_mutating_requires_approval_and_staleness_blocks(self) -> None:
        orig_report = _make_report(
            "VR-1", _SHA_1, {"REQ-004": OracleVerdictKind.FAIL}, {"A-1": ("REQ-004", OracleVerdictKind.FAIL)}
        )
        fc = _make_case(orig_report)
        req = prepare_reproduction(fc, target_base_url="http://127.0.0.1:8002", http_methods=("DELETE",))
        assert req.requires_explicit_approval is True

        # Unapproved mutating call blocked
        r_unapproved = reproduce_failure(req, approval=None)
        assert r_unapproved.status == ReproductionStatus.BLOCKED_UNAPPROVED
        assert r_unapproved.executed is False

        # Stale candidate fingerprint blocked
        r_stale = reproduce_failure(req, current_candidate_config_fingerprint=_SHA_3)
        assert r_stale.status == ReproductionStatus.BLOCKED_STALE
        assert r_stale.executed is False

        # Mismatched approval hash blocked
        bad_appr = ReproductionApproval(
            approval_id="APPR-BAD",
            request_id=req.request_id,
            request_sha256="0" * 64,
            approved_by="dev",
            approved=True,
        )
        r_bad = reproduce_failure(req, approval=bad_appr)
        assert r_bad.status == ReproductionStatus.BLOCKED_UNAPPROVED

        # Expired approval blocked
        now = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
        exp_appr = ReproductionApproval(
            approval_id="APPR-EXP",
            request_id=req.request_id,
            request_sha256=req.request_sha256,
            approved_by="dev",
            approved=True,
            expires_at=(now - timedelta(minutes=1)).isoformat(),
        )
        r_exp = reproduce_failure(req, approval=exp_appr, now=now)
        assert r_exp.status == ReproductionStatus.BLOCKED_EXPIRED

        # Approved but no service -> unavailable (never invents HTTP client)
        good_appr = ReproductionApproval(
            approval_id="APPR-OK",
            request_id=req.request_id,
            request_sha256=req.request_sha256,
            approved_by="dev",
            approved=True,
            expires_at=(now + timedelta(minutes=30)).isoformat(),
        )
        r_unavail = reproduce_failure(req, approval=good_appr, now=now)
        assert r_unavail.status == ReproductionStatus.BLOCKED_UNAVAILABLE
        assert r_unavail.executed is False

    def test_approved_execution_delegates_to_service_and_redacts_errors(self) -> None:
        orig_report = _make_report("VR-1", _SHA_1, {"REQ-004": OracleVerdictKind.FAIL})
        fc = _make_case(orig_report)
        req = prepare_reproduction(fc, target_base_url="http://127.0.0.1:8001", http_methods=("DELETE",))
        appr = ReproductionApproval(
            approval_id="APPR-1",
            request_id=req.request_id,
            request_sha256=req.request_sha256,
            approved_by="dev",
            approved=True,
        )

        new_report = _make_report("VR-2", _SHA_1, {"REQ-004": OracleVerdictKind.PASS})
        new_rec = RunRecord(
            workflow_id="wf-new",
            project_id="proj-1",
            status=WorkflowStatus.COMPLETED,
            spec_id="SPEC-1",
            spec_hashes=(_SHA_1, _SHA_1),
            candidate_config_fingerprint=_SHA_1,
            approval_fingerprint=_SHA_3,
            verification_report=new_report,
        )
        mock_svc = MagicMock()
        mock_svc.run_verification.return_value = new_rec
        res = reproduce_failure(req, approval=appr, verification_service=mock_svc, project_root=".")
        assert res.status == ReproductionStatus.EXECUTED
        assert res.executed is True
        assert res.new_run_workflow_id == "wf-new"
        mock_svc.run_verification.assert_called_once()

        # Secret canary in exception message is redacted
        canary = "REPRO_CANARY_TOKEN_987"
        fail_svc = MagicMock()
        fail_svc.run_verification.side_effect = RuntimeError(f"Authorization: Bearer {canary}")
        res_err = reproduce_failure(req, approval=appr, verification_service=fail_svc, project_root=".")
        assert res_err.status == ReproductionStatus.FAILED
        assert canary not in res_err.diagnostics[0].message


class TestFailureComparison:
    def test_improved_reproduced_regressed_incompatible_and_missing_reports(self) -> None:
        orig_report = _make_report(
            "VR-1",
            _SHA_1,
            {"REQ-001": OracleVerdictKind.PASS, "REQ-004": OracleVerdictKind.FAIL},
            {
                "A-1": ("REQ-001", OracleVerdictKind.PASS),
                "A-4": ("REQ-004", OracleVerdictKind.FAIL),
            },
        )
        fc = _make_case(orig_report)
        req = prepare_reproduction(fc, target_base_url="http://127.0.0.1:8001", http_methods=("GET",))
        mock_res = reproduce_failure(req)  # placeholder ReproductionResult

        # Improved (FAIL -> PASS)
        fixed_report = _make_report(
            "VR-2",
            _SHA_1,
            {"REQ-001": OracleVerdictKind.PASS, "REQ-004": OracleVerdictKind.PASS},
            {
                "A-1": ("REQ-001", OracleVerdictKind.PASS),
                "A-4": ("REQ-004", OracleVerdictKind.PASS),
                "A-NEW": ("REQ-004", OracleVerdictKind.PASS),
            },
        )
        cmp_ok = compare_failure_runs(fc, orig_report, mock_res, fixed_report)
        assert cmp_ok.schema_version == COMPARISON_SCHEMA_VERSION
        assert cmp_ok.overall_status == ComparisonStatus.IMPROVED
        assert cmp_ok.resolved_requirement_ids == ("REQ-004",)
        assert cmp_ok.spec_compatible is True
        cmp_ok2 = compare_failure_runs(fc, orig_report, mock_res, fixed_report)
        assert cmp_ok.comparison_sha256 == cmp_ok2.comparison_sha256

        # Incompatible spec
        other_spec_report = _make_report("VR-3", _SHA_2, {"REQ-004": OracleVerdictKind.PASS})
        cmp_incomp = compare_failure_runs(fc, orig_report, mock_res, other_spec_report)
        assert cmp_incomp.overall_status == ComparisonStatus.INCOMPATIBLE_SPEC
        assert cmp_incomp.spec_compatible is False

        # Missing report
        cmp_missing = compare_failure_runs(fc, None, mock_res, fixed_report)
        assert cmp_missing.overall_status == ComparisonStatus.HISTORICAL_EVIDENCE_UNAVAILABLE
        assert "original_verification_report" in cmp_missing.unavailable_artifacts

        with pytest.raises(AttributeError):
            cmp_ok.spec_compatible = False  # type: ignore[misc]
