"""Deterministic, secret-safe FailureCase capture from persisted RunRecord artifacts (M11.2)."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from featureguard.diagnostics.config import DiagnosticLimits
from featureguard.diagnostics.models import (
    FAILURE_CASE_SCHEMA_VERSION,
    FailureCase,
    SanitizedAssertionCitation,
    compute_failure_case_sha256,
)
from featureguard.explainer.explainer import sanitize_evidence_text
from featureguard.oracle.models import AssertionResult, OracleVerdictKind
from featureguard.services.models import RunRecord

# Additional strict header/cookie/bearer/query-param redaction patterns beyond explainer defaults.
_EXTRA_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?i)\b(authorization|proxy-authorization)\s*[:=]\s*[^\r\n;,]+"),
        r"\1: <REDACTED>",
    ),
    (
        re.compile(r"(?i)\b(cookie|set-cookie)\s*[:=]\s*[^\r\n]+"),
        r"\1: <REDACTED>",
    ),
    (
        re.compile(r"(?i)\b(x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret)\s*[:=]\s*['\"]?[^\s&'\";,}\]]+"),
        r"\1=<REDACTED>",
    ),
    (
        re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+"),
        r"\1 <REDACTED>",
    ),
    (
        re.compile(r"(?i)([?&](?:token|key|api_key|apikey|secret|password|auth)=)[^&\s#]+"),
        r"\1<REDACTED>",
    ),
)

_INCONCLUSIVE_VERDICTS = frozenset(
    {
        OracleVerdictKind.INSUFFICIENT_EVIDENCE,
        OracleVerdictKind.BLOCKED_BY_SPEC,
        OracleVerdictKind.NOT_EVALUABLE,
    }
)


def _sanitize_text(text: str | None, max_chars: int) -> tuple[str | None, bool]:
    """Redact common headers, cookies, tokens, and credentials, and bound length."""
    if text is None:
        return None, False
    if not isinstance(text, str):
        return "<REDACTED>", True

    cleaned, changed = sanitize_evidence_text(text, max_chars=max_chars)
    for pattern, replacement in _EXTRA_SECRET_PATTERNS:
        new_cleaned = pattern.sub(replacement, cleaned)
        if new_cleaned != cleaned:
            cleaned = new_cleaned
            changed = True
    if cleaned != text:
        changed = True
    if len(cleaned) > max_chars:
        if max_chars <= 3:
            return cleaned[:max_chars], True
        return cleaned[: max_chars - 3] + "...", True
    return cleaned, changed


def _sanitize_citation(
    requirement_id: str,
    assertion: AssertionResult,
    max_chars: int,
) -> SanitizedAssertionCitation:
    ev = assertion.evidence
    detail_raw = ev.detail if ev is not None else assertion.reason
    error_raw = ev.error if ev is not None else None

    detail_clean, d_redacted = _sanitize_text(detail_raw, max_chars)
    error_clean, e_redacted = _sanitize_text(error_raw, max_chars)

    return SanitizedAssertionCitation(
        assertion_id=assertion.assertion_id,
        requirement_id=requirement_id,
        claim_ref=assertion.claim_ref,
        verdict=assertion.verdict,
        sequence_id=ev.sequence_id if ev is not None else None,
        step_id=ev.step_id if ev is not None else None,
        status_code=ev.status_code if ev is not None else None,
        aborted=bool(ev.aborted) if ev is not None else False,
        detail=detail_clean or "",
        error=error_clean,
        redacted=bool(d_redacted or e_redacted or assertion.redacted_placeholder_observed),
    )


def capture_failure_case(
    run_record: RunRecord,
    *,
    binding_fingerprint: str | None = None,
    limits: DiagnosticLimits | None = None,
    captured_at: datetime | None = None,
) -> FailureCase:
    """Capture a deterministic, immutable, secret-safe ``FailureCase`` from a ``RunRecord``.

    Only authoritative M4 ``VerificationReport`` verdicts determine failed and
    inconclusive requirements. Missing historical artifacts (such as raw
    ``ExecutionTrace`` or ``binding_fingerprint``) are explicitly recorded in
    ``missing_artifacts`` and never fabricated.
    """
    if not isinstance(run_record, RunRecord):
        raise ValueError("run_record must be a RunRecord instance.")
    active_limits = limits if limits is not None else DiagnosticLimits()
    if not isinstance(active_limits, DiagnosticLimits):
        raise ValueError("limits must be a DiagnosticLimits instance.")

    ts = captured_at if captured_at is not None else datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    captured_at_str = ts.isoformat()

    missing: set[str] = {"execution_trace"}  # RunRecord does not persist raw ExecutionTrace objects
    if binding_fingerprint is None:
        missing.add("binding_fingerprint")
    if run_record.candidate_config_fingerprint is None:
        missing.add("candidate_config_fingerprint")
    if run_record.spec_hashes is None:
        missing.add("spec_hashes")
    if run_record.approval_fingerprint is None:
        missing.add("approval_fingerprint")

    failed_ids: list[str] = []
    inconclusive_ids: list[str] = []
    citations: list[SanitizedAssertionCitation] = []
    trace_seq_ids: set[str] = set()

    report = run_record.verification_report
    if report is None:
        missing.add("verification_report")
    else:
        for seq_id in report.trace_sequence_ids:
            if isinstance(seq_id, str) and seq_id.strip():
                trace_seq_ids.add(seq_id)

        for req_res in report.requirement_results:
            if req_res.verdict == OracleVerdictKind.FAIL:
                failed_ids.append(req_res.requirement_id)
            elif req_res.verdict in _INCONCLUSIVE_VERDICTS:
                inconclusive_ids.append(req_res.requirement_id)
            else:
                continue

            all_assertions = list(req_res.setup_assertion_results) + list(
                req_res.target_assertion_results
            )
            for assertion in all_assertions:
                if assertion.verdict == OracleVerdictKind.PASS:
                    continue
                if len(citations) >= active_limits.max_assertions_per_case:
                    missing.add("assertion_citations_truncated")
                    continue
                citations.append(
                    _sanitize_citation(
                        req_res.requirement_id,
                        assertion,
                        active_limits.max_citation_chars,
                    )
                )

    sorted_failed = tuple(sorted(set(failed_ids)))
    sorted_inconclusive = tuple(sorted(set(inconclusive_ids) - set(sorted_failed)))
    sorted_seq_ids = tuple(sorted(trace_seq_ids))
    sorted_missing = tuple(sorted(missing))
    sorted_citations = tuple(
        sorted(
            citations,
            key=lambda c: (c.requirement_id, c.assertion_id, c.claim_ref),
        )
    )

    case_sha256 = compute_failure_case_sha256(
        schema_version=FAILURE_CASE_SCHEMA_VERSION,
        run_workflow_id=run_record.workflow_id,
        project_id=run_record.project_id,
        candidate_config_name=run_record.candidate_config_name,
        candidate_config_fingerprint=run_record.candidate_config_fingerprint,
        spec_id=run_record.spec_id,
        spec_hashes=run_record.spec_hashes,
        binding_fingerprint=binding_fingerprint,
        approval_fingerprint=run_record.approval_fingerprint,
        failed_requirement_ids=sorted_failed,
        inconclusive_requirement_ids=sorted_inconclusive,
        assertion_citations=sorted_citations,
        trace_sequence_ids=sorted_seq_ids,
        trace_available=False,
        missing_artifacts=sorted_missing,
    )
    failure_case_id = f"fc-{run_record.workflow_id}-{case_sha256[:12]}"

    return FailureCase(
        failure_case_id=failure_case_id,
        schema_version=FAILURE_CASE_SCHEMA_VERSION,
        run_workflow_id=run_record.workflow_id,
        project_id=run_record.project_id,
        candidate_config_name=run_record.candidate_config_name,
        candidate_config_fingerprint=run_record.candidate_config_fingerprint,
        spec_id=run_record.spec_id,
        spec_hashes=run_record.spec_hashes,
        binding_fingerprint=binding_fingerprint,
        approval_fingerprint=run_record.approval_fingerprint,
        failed_requirement_ids=sorted_failed,
        inconclusive_requirement_ids=sorted_inconclusive,
        assertion_citations=sorted_citations,
        trace_sequence_ids=sorted_seq_ids,
        trace_available=False,
        missing_artifacts=sorted_missing,
        captured_at=captured_at_str,
        case_sha256=case_sha256,
    )
