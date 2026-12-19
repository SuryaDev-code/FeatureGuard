"""Unit and adversarial security tests for M11.2 FailureCase capture."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from featureguard.diagnostics import (
    DiagnosticLimits,
    capture_failure_case,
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
from featureguard.requirements.models import RequirementStatus
from featureguard.services.models import RunRecord

_SHA_1 = "1" * 64
_SHA_2 = "2" * 64
_SHA_3 = "3" * 64


def _make_run_record(
    *,
    report: VerificationReport | None,
    candidate_config_fingerprint: str | None = _SHA_1,
    spec_hashes: tuple[str, str] | None = (_SHA_2, _SHA_2),
    approval_fingerprint: str | None = _SHA_3,
) -> RunRecord:
    return RunRecord(
        workflow_id="wf-100",
        project_id="proj-100",
        status=WorkflowStatus.COMPLETED,
        spec_id="SPEC-100",
        spec_hashes=spec_hashes,
        candidate_config_name="cand-main",
        candidate_config_fingerprint=candidate_config_fingerprint,
        approval_fingerprint=approval_fingerprint,
        verification_report=report,
    )


class TestFailureCaseCapture:
    def test_mixed_failed_and_inconclusive_and_determinism(self) -> None:
        report = VerificationReport(
            report_id="VR-1",
            spec_id="SPEC-100",
            original_text_sha256=_SHA_2,
            normalized_text_sha256=_SHA_2,
            run_id="RUN-1",
            trace_sequence_ids=("SEQ-1", "SEQ-2"),
            requirement_results=(
                RequirementVerificationResult(
                    requirement_id="REQ-001",
                    title="Pass req",
                    spec_status=RequirementStatus.CLEAR,
                    verdict=OracleVerdictKind.PASS,
                    implementation_status=ImplementationStatus.IMPLEMENTED,
                    authoritative_claim_count=1,
                    non_authoritative_claim_count=0,
                ),
                RequirementVerificationResult(
                    requirement_id="REQ-002",
                    title="Fail req",
                    spec_status=RequirementStatus.CLEAR,
                    verdict=OracleVerdictKind.FAIL,
                    implementation_status=ImplementationStatus.MISSING,
                    authoritative_claim_count=1,
                    non_authoritative_claim_count=0,
                    target_assertion_results=(
                        AssertionResult(
                            assertion_id="A-FAIL",
                            claim_ref="REQ-002.action",
                            verdict=OracleVerdictKind.FAIL,
                            reason="Expected 204 got 200",
                            evidence=EvidenceCitation(
                                sequence_id="SEQ-1",
                                step_id="STEP-2",
                                status_code=200,
                                detail="Unexpected 200",
                            ),
                        ),
                    ),
                ),
                RequirementVerificationResult(
                    requirement_id="REQ-003",
                    title="Inconclusive req",
                    spec_status=RequirementStatus.CLEAR,
                    verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
                    implementation_status=ImplementationStatus.UNVERIFIED,
                    authoritative_claim_count=1,
                    non_authoritative_claim_count=0,
                    target_assertion_results=(
                        AssertionResult(
                            assertion_id="A-INC",
                            claim_ref="REQ-003.action",
                            verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
                            reason="No observation recorded",
                        ),
                    ),
                ),
            ),
            global_invariant_results=(),
            overall_verdict=OracleVerdictKind.FAIL,
            counts_by_verdict={"pass": 1, "fail": 1, "insufficient_evidence": 1},
        )
        rec = _make_run_record(report=report)
        c1 = capture_failure_case(rec, captured_at=datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc))
        c2 = capture_failure_case(rec, captured_at=datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc))

        assert c1.case_sha256 == c2.case_sha256
        assert c1.failure_case_id == c2.failure_case_id
        assert c1.failed_requirement_ids == ("REQ-002",)
        assert c1.inconclusive_requirement_ids == ("REQ-003",)
        assert c1.binding_fingerprint is None
        assert c1.trace_available is False
        assert "execution_trace" in c1.missing_artifacts
        assert "binding_fingerprint" in c1.missing_artifacts
        assert c1.trace_sequence_ids == ("SEQ-1", "SEQ-2")
        assert [c.assertion_id for c in c1.assertion_citations] == ["A-FAIL", "A-INC"]

    def test_missing_report_and_metadata_recorded_explicitly(self) -> None:
        rec = _make_run_record(
            report=None,
            candidate_config_fingerprint=None,
            spec_hashes=None,
            approval_fingerprint=None,
        )
        case = capture_failure_case(rec)
        assert case.failed_requirement_ids == ()
        assert case.inconclusive_requirement_ids == ()
        assert set(case.missing_artifacts) == {
            "approval_fingerprint",
            "binding_fingerprint",
            "candidate_config_fingerprint",
            "execution_trace",
            "spec_hashes",
            "verification_report",
        }

    def test_secret_canary_redaction_and_citation_truncation(self) -> None:
        canary_auth = "CANARY_BEARER_TOKEN_XYZ987"
        canary_cookie = "CANARY_SESSION_COOKIE_ABC123"
        canary_key = "CANARY_API_KEY_SECRET_555"
        canary_q = "CANARY_QUERY_TOKEN_777"

        report = VerificationReport(
            report_id="VR-SEC",
            spec_id="SPEC-100",
            original_text_sha256=_SHA_2,
            normalized_text_sha256=_SHA_2,
            run_id="RUN-SEC",
            requirement_results=(
                RequirementVerificationResult(
                    requirement_id="REQ-001",
                    title="Auth fail",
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
                            reason="Auth error",
                            evidence=EvidenceCitation(
                                sequence_id="SEQ-1",
                                detail=f"Authorization: Bearer {canary_auth}; Cookie: sid={canary_cookie}",
                                error=f"api_key={canary_key} GET /x?token={canary_q}",
                            ),
                        ),
                        AssertionResult(
                            assertion_id="A-2",
                            claim_ref="REQ-001.action",
                            verdict=OracleVerdictKind.FAIL,
                            reason="Truncated second citation",
                        ),
                    ),
                ),
            ),
            global_invariant_results=(),
            overall_verdict=OracleVerdictKind.FAIL,
            counts_by_verdict={"fail": 1},
        )
        rec = _make_run_record(report=report)
        case = capture_failure_case(rec, limits=DiagnosticLimits(max_assertions_per_case=1))
        dumped = json.dumps(serialize_failure_case(case))

        for canary in (canary_auth, canary_cookie, canary_key, canary_q):
            assert canary not in dumped
            assert canary not in repr(case)
        assert case.assertion_citations[0].redacted is True
        assert "assertion_citations_truncated" in case.missing_artifacts
        assert len(case.assertion_citations) == 1
