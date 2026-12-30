"""Deterministic, read-only M4 verification verdict explanations (M9.3C.4)."""

from collections.abc import Sequence
from types import MappingProxyType
from typing import Any

from featureguard.oracle.models import (
    AssertionResult,
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
)
from featureguard.orchestrator import OrchestrationDiagnostic
from featureguard.services.models import RunRecord

VERDICT_DEFINITIONS: MappingProxyType[str, str] = MappingProxyType(
    {
        ImplementationStatus.IMPLEMENTED.value: (
            "Evaluated M4 assertions passed against observed runtime HTTP responses "
            "(does not claim universal correctness outside tested scenarios)."
        ),
        ImplementationStatus.PARTIALLY_IMPLEMENTED.value: (
            "Some expected behavior was verified, while at least one assertion failed "
            "or lacked sufficient runtime evidence."
        ),
        ImplementationStatus.MISSING.value: (
            "Executable runtime verification observed concrete M4 assertion failures "
            "indicating expected behavior was not satisfied."
        ),
        ImplementationStatus.UNVERIFIED.value: (
            "Available evidence is insufficient to determine whether the behavior is "
            "implemented (UNVERIFIED does NOT mean MISSING)."
        ),
    }
)


def _format_assertion_evidence(item: AssertionResult) -> dict[str, Any]:
    ev = item.evidence
    citation = None
    if ev is not None:
        parts = [f"seq={ev.sequence_id}"]
        if ev.step_id is not None:
            parts.append(f"step={ev.step_id}")
        if ev.status_code is not None:
            parts.append(f"http={ev.status_code}")
        if ev.aborted:
            parts.append("aborted=true")
        if ev.error:
            parts.append(f"error={ev.error}")
        citation = ", ".join(parts)
    return {
        "assertion_id": item.assertion_id,
        "claim_ref": item.claim_ref,
        "verdict": item.verdict.value,
        "reason": item.reason,
        "citation": citation,
        "redacted_placeholder_observed": item.redacted_placeholder_observed,
    }


def _collect_all_assertions(req: RequirementVerificationResult) -> list[AssertionResult]:
    items: list[AssertionResult] = []
    items.extend(req.setup_assertion_results)
    items.extend(req.target_assertion_results)
    for inv in req.invariant_results:
        items.extend(inv.assertion_results)
    return items


def explain_requirement_result(
    req: RequirementVerificationResult,
    *,
    diagnostics: Sequence[OrchestrationDiagnostic] = (),
) -> dict[str, Any]:
    """Build a deterministic, evidence-backed explanation for one M4 requirement result."""
    all_assertions = _collect_all_assertions(req)
    passed = [a for a in all_assertions if a.verdict == OracleVerdictKind.PASS]
    failed = [a for a in all_assertions if a.verdict == OracleVerdictKind.FAIL]
    unverified = [
        a
        for a in all_assertions
        if a.verdict
        not in (
            OracleVerdictKind.PASS,
            OracleVerdictKind.FAIL,
        )
    ]

    limitations: list[str] = []
    if req.unmapped_authoritative_claims:
        limitations.append(
            f"{len(req.unmapped_authoritative_claims)} authoritative claim(s) had no mapped executable assertion."
        )
    if req.non_authoritative_claim_count > 0:
        limitations.append(
            f"{req.non_authoritative_claim_count} non-authoritative claim(s) excluded from authoritative verdict."
        )
    if req.spec_status.value != "clear":
        limitations.append(
            f"Specification status for this requirement is '{req.spec_status.value}'."
        )
    if any(a.redacted_placeholder_observed for a in all_assertions):
        limitations.append("One or more runtime assertions observed '<REDACTED>' placeholders.")

    status_val = req.implementation_status.value
    if req.implementation_status == ImplementationStatus.IMPLEMENTED:
        explanation = (
            f"Evaluated runtime evidence supports {req.requirement_id}: "
            f"{len(passed)} assertion(s) passed; no unmet assertions recorded. "
            "This reflects only the executed test scenarios and does not claim universal correctness."
        )
        investigation_next = "Review the exported report for scenario and assertion coverage scope."
    elif req.implementation_status == ImplementationStatus.PARTIALLY_IMPLEMENTED:
        explanation = (
            f"Partial verification for {req.requirement_id}: {len(passed)} assertion(s) passed, "
            f"{len(failed)} failed, and {len(unverified)} remained unverified or blocked."
        )
        investigation_next = (
            "Inspect the unmet or unverified assertion(s) and their recorded runtime observations."
        )
    elif req.implementation_status == ImplementationStatus.MISSING:
        explanation = (
            f"Runtime M4 verification observed {len(failed)} failing assertion(s) for "
            f"{req.requirement_id} ({len(passed)} passed, {len(unverified)} unverified). "
            "Conclusion is based on observed HTTP responses, not static code absence."
        )
        investigation_next = (
            "Inspect the unmet assertion(s), expected behavior, and corresponding target application endpoint."
        )
    else:  # UNVERIFIED
        detail = (
            req.summary.strip()
            if isinstance(req.summary, str) and req.summary.strip()
            else (
                "No runtime assertions were evaluated."
                if not all_assertions
                else f"{len(unverified)} assertion(s) lacked sufficient runtime evidence."
            )
        )
        explanation = (
            f"Insufficient evidence to determine whether {req.requirement_id} is implemented "
            f"(M4 verdict={req.verdict.value}; UNVERIFIED does NOT mean MISSING). {detail}"
        )
        if req.spec_status.value != "clear":
            investigation_next = (
                "Clarify open requirement ambiguities with 'featureguard requirements review'."
            )
        elif req.unmapped_authoritative_claims:
            investigation_next = (
                "Complete model/ActionBinding coverage for unmapped claims before re-running verification."
            )
        elif diagnostics:
            investigation_next = (
                "Inspect run diagnostics to see what prevented runtime evidence collection."
            )
        else:
            investigation_next = (
                "Execute verification against a running target with approved bindings to collect runtime evidence."
            )

    return {
        "requirement_id": req.requirement_id,
        "title": req.title,
        "oracle_verdict": req.verdict.value,
        "implementation_status": status_val,
        "meaning": VERDICT_DEFINITIONS[status_val],
        "explanation": explanation,
        "assertion_counts": {
            "total": len(all_assertions),
            "passed": len(passed),
            "failed": len(failed),
            "unverified": len(unverified),
        },
        "passed_assertions": [_format_assertion_evidence(a) for a in passed],
        "unmet_assertions": [_format_assertion_evidence(a) for a in failed],
        "unverified_assertions": [_format_assertion_evidence(a) for a in unverified],
        "attested_conditions": [
            {
                "claim_ref": att.claim_ref,
                "reviewer_id": att.reviewer_id,
                "request_sha256": att.request_sha256,
                "claim_text": att.claim_text,
                "rationale": att.rationale,
                "status_label": (
                    f"confirmed by reviewer {att.reviewer_id}, not verified by SpecTrace"
                ),
            }
            for att in req.attested_conditions
        ],
        "limitations": limitations,
        "investigation_next": investigation_next,
    }


def explain_verification_report(record: RunRecord) -> dict[str, Any]:
    """Summarize authoritative M4 verdicts, evidence, and limitations for a RunRecord."""
    report = record.verification_report
    counts_by_status = {status.value: 0 for status in ImplementationStatus}
    limitations: list[str] = []

    if record.status.value == "compiled_no_target":
        limitations.append(
            "Verification ran with --no-target; no live HTTP requests were executed."
        )
    if record.model_approval_verified is False:
        limitations.append("Model approval was missing, rejected, or invalid for this run.")
    if record.diagnostics:
        limitations.append(
            f"{len(record.diagnostics)} orchestration diagnostic(s) recorded."
        )

    if report is None:
        limitations.append(
            "No M4 VerificationReport was recorded for this run (historical data only; verification was not rerun)."
        )
        return {
            "overall_verdict": None,
            "counts_by_status": counts_by_status,
            "verdict_definitions": dict(VERDICT_DEFINITIONS),
            "requirement_explanations": [],
            "limitations": limitations,
            "notes": [
                "M4 Independent Verification Oracle is the sole verdict authority.",
                "Static code evidence (M5) is advisory and does not establish runtime behavior.",
                "AI-generated explanations (M7.5B) are non-authoritative.",
            ],
        }

    req_explanations: list[dict[str, Any]] = []
    for req in report.requirement_results:
        counts_by_status[req.implementation_status.value] = (
            counts_by_status.get(req.implementation_status.value, 0) + 1
        )
        req_explanations.append(
            explain_requirement_result(req, diagnostics=record.diagnostics)
        )

    return {
        "overall_verdict": report.overall_verdict.value,
        "counts_by_status": counts_by_status,
        "verdict_definitions": dict(VERDICT_DEFINITIONS),
        "requirement_explanations": req_explanations,
        "limitations": limitations,
        "notes": [
            "M4 Independent Verification Oracle is the sole verdict authority.",
            "Static code evidence (M5) is advisory and does not establish runtime behavior.",
            "AI-generated explanations (M7.5B) are non-authoritative.",
        ],
    }
