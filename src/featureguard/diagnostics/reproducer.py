"""Controlled failure reproduction and deterministic M4 comparison (M11.5).

Separates pure reproduction preparation (``prepare_reproduction``) from
explicitly approved execution (``reproduce_failure``) reusing the existing
``VerificationService`` (M2/M4/M9.6). Never introduces a second HTTP client,
never launches candidate apps, never modifies source code, and never overrides
M4 verification verdicts.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any

from featureguard.diagnostics.capture import _sanitize_text
from featureguard.diagnostics.models import FailureCase
from featureguard.oracle.models import OracleVerdictKind, VerificationReport
from featureguard.services.models import RunRecord
from featureguard.services.verification_service import VerificationService

REPRODUCER_SCHEMA_VERSION = "1.0"
COMPARISON_SCHEMA_VERSION = "1.0"
MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class ReproductionStatus(StrEnum):
    """Outcome status of a controlled reproduction attempt."""

    READY = "ready"
    EXECUTED = "executed"
    BLOCKED_STALE = "blocked_stale"
    BLOCKED_UNAPPROVED = "blocked_unapproved"
    BLOCKED_EXPIRED = "blocked_expired"
    BLOCKED_UNAVAILABLE = "blocked_unavailable"
    FAILED = "failed"


class ComparisonStatus(StrEnum):
    """Categorical comparison status between original and new M4 verdicts."""

    FAILURE_REPRODUCED = "failure_reproduced"
    FAILURE_NO_LONGER_OBSERVED = "failure_no_longer_observed"
    IMPROVED = "improved"
    REGRESSED = "regressed"
    UNCHANGED = "unchanged"
    NEW_FAILURE = "new_failure"
    INCONCLUSIVE = "inconclusive"
    INCOMPATIBLE_SPEC = "incompatible_spec"
    HISTORICAL_EVIDENCE_UNAVAILABLE = "historical_evidence_unavailable"


@dataclass(frozen=True)
class ReproductionDiagnostic:
    """Sanitized diagnostic emitted during reproduction or comparison."""

    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message}


def _compute_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ReproductionApprovalRequest:
    """Immutable preparation record binding a reproduction to exact fingerprints."""

    request_id: str
    schema_version: str
    failure_case_id: str
    case_sha256: str
    original_run_workflow_id: str
    candidate_config_fingerprint: str | None
    spec_id: str | None
    spec_hashes: tuple[str, str] | None
    binding_fingerprint: str | None
    approval_fingerprint: str | None
    target_base_url: str
    http_methods: tuple[str, ...]
    requires_explicit_approval: bool
    missing_artifacts: tuple[str, ...]
    request_sha256: str


@dataclass(frozen=True)
class ReproductionApproval:
    """Explicit, request-bound human authorization for a controlled reproduction."""

    approval_id: str
    request_id: str
    request_sha256: str
    approved_by: str
    approved: bool
    expires_at: str | None = None

    def __post_init__(self) -> None:
        if not self.approval_id.strip():
            raise ValueError("approval_id must be non-empty.")
        if not self.request_id.strip():
            raise ValueError("request_id must be non-empty.")
        if not self.request_sha256.strip():
            raise ValueError("request_sha256 must be non-empty.")
        if not self.approved_by.strip():
            raise ValueError("approved_by must be non-empty.")
        if not isinstance(self.approved, bool):
            raise ValueError("approved must be a boolean.")
        if self.expires_at is not None:
            datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))


@dataclass(frozen=True)
class ReproductionResult:
    """Immutable outcome of a controlled reproduction run."""

    failure_case_id: str
    case_sha256: str
    status: ReproductionStatus
    executed: bool
    new_run_workflow_id: str | None
    new_run_record: RunRecord | None
    candidate_config_fingerprint: str | None
    spec_hashes: tuple[str, str] | None
    binding_fingerprint: str | None
    approval_id: str | None
    comparison_possible: bool
    unavailable_artifacts: tuple[str, ...]
    diagnostics: tuple[ReproductionDiagnostic, ...]


@dataclass(frozen=True)
class AssertionChange:
    """Change summary for a single assertion matched by assertion_id."""

    assertion_id: str
    requirement_id: str
    change_kind: str  # "added" | "removed" | "changed" | "unchanged"
    original_verdict: str | None
    new_verdict: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "assertion_id": self.assertion_id,
            "requirement_id": self.requirement_id,
            "change_kind": self.change_kind,
            "original_verdict": self.original_verdict,
            "new_verdict": self.new_verdict,
        }


@dataclass(frozen=True)
class RequirementChange:
    """Authoritative M4 verdict comparison for one requirement."""

    requirement_id: str
    status: ComparisonStatus
    original_verdict: str | None
    new_verdict: str | None
    original_implementation_status: str | None
    new_implementation_status: str | None
    assertion_changes: tuple[AssertionChange, ...]
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "status": self.status.value,
            "original_verdict": self.original_verdict,
            "new_verdict": self.new_verdict,
            "original_implementation_status": self.original_implementation_status,
            "new_implementation_status": self.new_implementation_status,
            "assertion_changes": [a.to_dict() for a in self.assertion_changes],
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class FailureComparisonReport:
    """Immutable, deterministic before/after comparison of M4 verification reports."""

    comparison_id: str
    schema_version: str
    failure_case_id: str
    original_run_id: str
    new_run_id: str | None
    spec_compatible: bool
    overall_status: ComparisonStatus
    requirement_changes: tuple[RequirementChange, ...]
    resolved_requirement_ids: tuple[str, ...]
    persistent_failure_ids: tuple[str, ...]
    regressed_requirement_ids: tuple[str, ...]
    inconclusive_ids: tuple[str, ...]
    unavailable_artifacts: tuple[str, ...]
    comparison_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "comparison_id": self.comparison_id,
            "schema_version": self.schema_version,
            "failure_case_id": self.failure_case_id,
            "original_run_id": self.original_run_id,
            "new_run_id": self.new_run_id,
            "spec_compatible": self.spec_compatible,
            "overall_status": self.overall_status.value,
            "requirement_changes": [r.to_dict() for r in self.requirement_changes],
            "resolved_requirement_ids": list(self.resolved_requirement_ids),
            "persistent_failure_ids": list(self.persistent_failure_ids),
            "regressed_requirement_ids": list(self.regressed_requirement_ids),
            "inconclusive_ids": list(self.inconclusive_ids),
            "unavailable_artifacts": list(self.unavailable_artifacts),
            "comparison_sha256": self.comparison_sha256,
        }


def prepare_reproduction(
    failure_case: FailureCase,
    *,
    target_base_url: str,
    http_methods: Sequence[str] = ("GET",),
    current_candidate_config_fingerprint: str | None = None,
    current_spec_id: str | None = None,
    current_spec_hashes: tuple[str, str] | None = None,
    current_binding_fingerprint: str | None = None,
    current_approval_fingerprint: str | None = None,
) -> ReproductionApprovalRequest:
    """Prepare an immutable, fingerprinted reproduction approval request (no HTTP execution)."""
    if not isinstance(failure_case, FailureCase):
        raise ValueError("failure_case must be a FailureCase instance.")
    if not isinstance(target_base_url, str) or not target_base_url.strip():
        raise ValueError("target_base_url must be a non-empty string.")
    methods = tuple(sorted({str(m).strip().upper() for m in http_methods if str(m).strip()}))
    if not methods:
        raise ValueError("http_methods must contain at least one HTTP method.")

    requires_approval = bool(set(methods) & MUTATING_HTTP_METHODS)
    eff_cand_fp = (
        current_candidate_config_fingerprint
        if current_candidate_config_fingerprint is not None
        else failure_case.candidate_config_fingerprint
    )
    eff_spec_id = current_spec_id if current_spec_id is not None else failure_case.spec_id
    eff_spec_hashes = (
        current_spec_hashes if current_spec_hashes is not None else failure_case.spec_hashes
    )
    eff_bind_fp = (
        current_binding_fingerprint
        if current_binding_fingerprint is not None
        else failure_case.binding_fingerprint
    )
    eff_appr_fp = (
        current_approval_fingerprint
        if current_approval_fingerprint is not None
        else failure_case.approval_fingerprint
    )

    payload = {
        "schema_version": REPRODUCER_SCHEMA_VERSION,
        "failure_case_id": failure_case.failure_case_id,
        "case_sha256": failure_case.case_sha256,
        "original_run_workflow_id": failure_case.run_workflow_id,
        "candidate_config_fingerprint": eff_cand_fp,
        "spec_id": eff_spec_id,
        "spec_hashes": list(eff_spec_hashes) if eff_spec_hashes is not None else None,
        "binding_fingerprint": eff_bind_fp,
        "approval_fingerprint": eff_appr_fp,
        "target_base_url": target_base_url.strip(),
        "http_methods": list(methods),
        "requires_explicit_approval": requires_approval,
        "missing_artifacts": list(failure_case.missing_artifacts),
    }
    request_sha256 = _compute_sha256(payload)
    request_id = f"rreq-{failure_case.run_workflow_id}-{request_sha256[:12]}"

    return ReproductionApprovalRequest(
        request_id=request_id,
        schema_version=REPRODUCER_SCHEMA_VERSION,
        failure_case_id=failure_case.failure_case_id,
        case_sha256=failure_case.case_sha256,
        original_run_workflow_id=failure_case.run_workflow_id,
        candidate_config_fingerprint=eff_cand_fp,
        spec_id=eff_spec_id,
        spec_hashes=eff_spec_hashes,
        binding_fingerprint=eff_bind_fp,
        approval_fingerprint=eff_appr_fp,
        target_base_url=target_base_url.strip(),
        http_methods=methods,
        requires_explicit_approval=requires_approval,
        missing_artifacts=failure_case.missing_artifacts,
        request_sha256=request_sha256,
    )


def _check_staleness(
    request: ReproductionApprovalRequest,
    *,
    current_candidate_config_fingerprint: str | None,
    current_spec_id: str | None,
    current_spec_hashes: tuple[str, str] | None,
    current_binding_fingerprint: str | None,
    current_approval_fingerprint: str | None,
) -> list[ReproductionDiagnostic]:
    diags: list[ReproductionDiagnostic] = []
    if (
        current_candidate_config_fingerprint is not None
        and request.candidate_config_fingerprint != current_candidate_config_fingerprint
    ):
        diags.append(
            ReproductionDiagnostic(
                code="STALE_CANDIDATE_FINGERPRINT",
                message="Candidate configuration fingerprint changed since reproduction was prepared.",
            )
        )
    if current_spec_id is not None and request.spec_id != current_spec_id:
        diags.append(
            ReproductionDiagnostic(
                code="STALE_SPEC_ID",
                message="Specification ID changed since reproduction was prepared.",
            )
        )
    if current_spec_hashes is not None and request.spec_hashes != current_spec_hashes:
        diags.append(
            ReproductionDiagnostic(
                code="STALE_SPEC_HASHES",
                message="Specification hashes changed since reproduction was prepared.",
            )
        )
    if (
        current_binding_fingerprint is not None
        and request.binding_fingerprint != current_binding_fingerprint
    ):
        diags.append(
            ReproductionDiagnostic(
                code="STALE_BINDING_FINGERPRINT",
                message="Binding fingerprint changed since reproduction was prepared.",
            )
        )
    if (
        current_approval_fingerprint is not None
        and request.approval_fingerprint != current_approval_fingerprint
    ):
        diags.append(
            ReproductionDiagnostic(
                code="STALE_APPROVAL_FINGERPRINT",
                message="Model approval fingerprint changed since reproduction was prepared.",
            )
        )
    return diags


def compute_reproduction_request_sha256(request: ReproductionApprovalRequest) -> str:
    """Recompute the canonical SHA-256 fingerprint of a ``ReproductionApprovalRequest``."""
    payload = {
        "schema_version": request.schema_version,
        "failure_case_id": request.failure_case_id,
        "case_sha256": request.case_sha256,
        "original_run_workflow_id": request.original_run_workflow_id,
        "candidate_config_fingerprint": request.candidate_config_fingerprint,
        "spec_id": request.spec_id,
        "spec_hashes": list(request.spec_hashes) if request.spec_hashes is not None else None,
        "binding_fingerprint": request.binding_fingerprint,
        "approval_fingerprint": request.approval_fingerprint,
        "target_base_url": request.target_base_url,
        "http_methods": list(request.http_methods),
        "requires_explicit_approval": request.requires_explicit_approval,
        "missing_artifacts": list(request.missing_artifacts),
    }
    return _compute_sha256(payload)


def reproduce_failure(
    request: ReproductionApprovalRequest,
    *,
    approval: ReproductionApproval | None = None,
    verification_service: VerificationService | None = None,
    project_root: str | Path | None = None,
    current_candidate_config_fingerprint: str | None = None,
    current_spec_id: str | None = None,
    current_spec_hashes: tuple[str, str] | None = None,
    current_binding_fingerprint: str | None = None,
    current_approval_fingerprint: str | None = None,
    now: datetime | None = None,
    run_kwargs: Mapping[str, Any] | None = None,
) -> ReproductionResult:
    """Validate authorization & staleness, then execute via ``VerificationService``."""
    if not isinstance(request, ReproductionApprovalRequest):
        raise ValueError("request must be a ReproductionApprovalRequest instance.")

    # 0. Verify request fingerprint integrity (defends against post-approval request tampering)
    expected_req_sha = compute_reproduction_request_sha256(request)
    if request.request_sha256 != expected_req_sha:
        return ReproductionResult(
            failure_case_id=request.failure_case_id,
            case_sha256=request.case_sha256,
            status=ReproductionStatus.BLOCKED_STALE,
            executed=False,
            new_run_workflow_id=None,
            new_run_record=None,
            candidate_config_fingerprint=request.candidate_config_fingerprint,
            spec_hashes=request.spec_hashes,
            binding_fingerprint=request.binding_fingerprint,
            approval_id=approval.approval_id if approval else None,
            comparison_possible=False,
            unavailable_artifacts=request.missing_artifacts,
            diagnostics=(
                ReproductionDiagnostic(
                    code="REQUEST_INTEGRITY_MISMATCH",
                    message="ReproductionApprovalRequest contents do not match its request_sha256 fingerprint.",
                ),
            ),
        )

    # 1. Check staleness immediately before execution
    stale_diags = _check_staleness(
        request,
        current_candidate_config_fingerprint=current_candidate_config_fingerprint,
        current_spec_id=current_spec_id,
        current_spec_hashes=current_spec_hashes,
        current_binding_fingerprint=current_binding_fingerprint,
        current_approval_fingerprint=current_approval_fingerprint,
    )
    if stale_diags:
        return ReproductionResult(
            failure_case_id=request.failure_case_id,
            case_sha256=request.case_sha256,
            status=ReproductionStatus.BLOCKED_STALE,
            executed=False,
            new_run_workflow_id=None,
            new_run_record=None,
            candidate_config_fingerprint=request.candidate_config_fingerprint,
            spec_hashes=request.spec_hashes,
            binding_fingerprint=request.binding_fingerprint,
            approval_id=approval.approval_id if approval else None,
            comparison_possible=False,
            unavailable_artifacts=request.missing_artifacts,
            diagnostics=tuple(stale_diags),
        )

    # 2. Enforce explicit approval for mutating HTTP methods (never trust forged requires_explicit_approval=False)
    methods_require_approval = bool(
        {str(m).strip().upper() for m in request.http_methods} & MUTATING_HTTP_METHODS
    )
    if (request.requires_explicit_approval or methods_require_approval) and approval is None:
        return ReproductionResult(
            failure_case_id=request.failure_case_id,
            case_sha256=request.case_sha256,
            status=ReproductionStatus.BLOCKED_UNAPPROVED,
            executed=False,
            new_run_workflow_id=None,
            new_run_record=None,
            candidate_config_fingerprint=request.candidate_config_fingerprint,
            spec_hashes=request.spec_hashes,
            binding_fingerprint=request.binding_fingerprint,
            approval_id=None,
            comparison_possible=False,
            unavailable_artifacts=request.missing_artifacts,
            diagnostics=(
                ReproductionDiagnostic(
                    code="APPROVAL_REQUIRED",
                    message=(
                        f"Explicit ReproductionApproval required for HTTP method(s): "
                        f"{', '.join(request.http_methods)}."
                    ),
                ),
            ),
        )

    if approval is not None:
        if not isinstance(approval, ReproductionApproval):
            raise ValueError("approval must be a ReproductionApproval instance.")
        if (
            not approval.approved
            or approval.request_id != request.request_id
            or approval.request_sha256 != request.request_sha256
        ):
            return ReproductionResult(
                failure_case_id=request.failure_case_id,
                case_sha256=request.case_sha256,
                status=ReproductionStatus.BLOCKED_UNAPPROVED,
                executed=False,
                new_run_workflow_id=None,
                new_run_record=None,
                candidate_config_fingerprint=request.candidate_config_fingerprint,
                spec_hashes=request.spec_hashes,
                binding_fingerprint=request.binding_fingerprint,
                approval_id=approval.approval_id,
                comparison_possible=False,
                unavailable_artifacts=request.missing_artifacts,
                diagnostics=(
                    ReproductionDiagnostic(
                        code="APPROVAL_MISMATCH_OR_DENIED",
                        message="Approval is denied or does not match the exact reproduction request fingerprint.",
                    ),
                ),
            )
        if approval.expires_at is not None:
            current_time = now if now is not None else datetime.now(timezone.utc)
            if current_time.tzinfo is None:
                current_time = current_time.replace(tzinfo=timezone.utc)
            exp_dt = datetime.fromisoformat(approval.expires_at.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if current_time >= exp_dt:
                return ReproductionResult(
                    failure_case_id=request.failure_case_id,
                    case_sha256=request.case_sha256,
                    status=ReproductionStatus.BLOCKED_EXPIRED,
                    executed=False,
                    new_run_workflow_id=None,
                    new_run_record=None,
                    candidate_config_fingerprint=request.candidate_config_fingerprint,
                    spec_hashes=request.spec_hashes,
                    binding_fingerprint=request.binding_fingerprint,
                    approval_id=approval.approval_id,
                    comparison_possible=False,
                    unavailable_artifacts=request.missing_artifacts,
                    diagnostics=(
                        ReproductionDiagnostic(
                            code="APPROVAL_EXPIRED",
                            message="Reproduction approval has expired.",
                        ),
                    ),
                )

    # 3. Require existing VerificationService and project_root (no second HTTP client)
    if verification_service is None or project_root is None:
        return ReproductionResult(
            failure_case_id=request.failure_case_id,
            case_sha256=request.case_sha256,
            status=ReproductionStatus.BLOCKED_UNAVAILABLE,
            executed=False,
            new_run_workflow_id=None,
            new_run_record=None,
            candidate_config_fingerprint=request.candidate_config_fingerprint,
            spec_hashes=request.spec_hashes,
            binding_fingerprint=request.binding_fingerprint,
            approval_id=approval.approval_id if approval else None,
            comparison_possible=False,
            unavailable_artifacts=request.missing_artifacts + ("verification_service",),
            diagnostics=(
                ReproductionDiagnostic(
                    code="SERVICE_UNAVAILABLE",
                    message="VerificationService and project_root are required for controlled reproduction.",
                ),
            ),
        )

    kwargs = dict(run_kwargs or {})
    kwargs["target_base_url"] = request.target_base_url
    try:
        new_record = verification_service.run_verification(project_root, **kwargs)
    except Exception as exc:
        safe_msg, _ = _sanitize_text(str(exc), 300)
        return ReproductionResult(
            failure_case_id=request.failure_case_id,
            case_sha256=request.case_sha256,
            status=ReproductionStatus.FAILED,
            executed=False,
            new_run_workflow_id=None,
            new_run_record=None,
            candidate_config_fingerprint=request.candidate_config_fingerprint,
            spec_hashes=request.spec_hashes,
            binding_fingerprint=request.binding_fingerprint,
            approval_id=approval.approval_id if approval else None,
            comparison_possible=False,
            unavailable_artifacts=request.missing_artifacts,
            diagnostics=(
                ReproductionDiagnostic(
                    code="EXECUTION_ERROR",
                    message=safe_msg or "Verification execution failed.",
                ),
            ),
        )

    return ReproductionResult(
        failure_case_id=request.failure_case_id,
        case_sha256=request.case_sha256,
        status=ReproductionStatus.EXECUTED,
        executed=True,
        new_run_workflow_id=new_record.workflow_id,
        new_run_record=new_record,
        candidate_config_fingerprint=new_record.candidate_config_fingerprint,
        spec_hashes=new_record.spec_hashes,
        binding_fingerprint=request.binding_fingerprint,
        approval_id=approval.approval_id if approval else None,
        comparison_possible=new_record.verification_report is not None,
        unavailable_artifacts=request.missing_artifacts,
        diagnostics=(),
    )


def compare_failure_runs(
    original_failure_case: FailureCase,
    original_report: VerificationReport | None,
    reproduction_result: ReproductionResult,
    new_report: VerificationReport | None,
) -> FailureComparisonReport:
    """Deterministically compare original and reproduced M4 verification reports."""
    unavailable = set(original_failure_case.missing_artifacts)
    if original_report is None:
        unavailable.add("original_verification_report")
    if new_report is None:
        unavailable.add("new_verification_report")
    sorted_unavailable = tuple(sorted(unavailable))

    if original_report is None or new_report is None:
        payload = {
            "schema_version": COMPARISON_SCHEMA_VERSION,
            "failure_case_id": original_failure_case.failure_case_id,
            "original_run_id": original_failure_case.run_workflow_id,
            "new_run_id": reproduction_result.new_run_workflow_id,
            "spec_compatible": False,
            "overall_status": ComparisonStatus.HISTORICAL_EVIDENCE_UNAVAILABLE.value,
            "unavailable_artifacts": list(sorted_unavailable),
        }
        sha = _compute_sha256(payload)
        return FailureComparisonReport(
            comparison_id=f"cmp-{original_failure_case.run_workflow_id}-{sha[:12]}",
            schema_version=COMPARISON_SCHEMA_VERSION,
            failure_case_id=original_failure_case.failure_case_id,
            original_run_id=original_failure_case.run_workflow_id,
            new_run_id=reproduction_result.new_run_workflow_id,
            spec_compatible=False,
            overall_status=ComparisonStatus.HISTORICAL_EVIDENCE_UNAVAILABLE,
            requirement_changes=(),
            resolved_requirement_ids=(),
            persistent_failure_ids=(),
            regressed_requirement_ids=(),
            inconclusive_ids=(),
            unavailable_artifacts=sorted_unavailable,
            comparison_sha256=sha,
        )

    spec_compatible = (
        original_report.spec_id == new_report.spec_id
        and original_report.original_text_sha256 == new_report.original_text_sha256
        and original_report.normalized_text_sha256 == new_report.normalized_text_sha256
    )

    orig_by_id = {r.requirement_id: r for r in original_report.requirement_results}
    new_by_id = {r.requirement_id: r for r in new_report.requirement_results}
    all_req_ids = sorted(set(orig_by_id) | set(new_by_id))

    req_changes: list[RequirementChange] = []
    resolved: list[str] = []
    persistent: list[str] = []
    regressed: list[str] = []
    inconclusive: list[str] = []

    for rid in all_req_ids:
        o_req = orig_by_id.get(rid)
        n_req = new_by_id.get(rid)
        o_v = o_req.verdict if o_req is not None else None
        n_v = n_req.verdict if n_req is not None else None

        # Match assertions by assertion_id
        o_ass = {
            a.assertion_id: a
            for a in ((o_req.setup_assertion_results + o_req.target_assertion_results) if o_req else ())
        }
        n_ass = {
            a.assertion_id: a
            for a in ((n_req.setup_assertion_results + n_req.target_assertion_results) if n_req else ())
        }
        a_changes: list[AssertionChange] = []
        for aid in sorted(set(o_ass) | set(n_ass)):
            oa = o_ass.get(aid)
            na = n_ass.get(aid)
            if oa is None and na is not None:
                kind = "added"
            elif oa is not None and na is None:
                kind = "removed"
            elif oa is not None and na is not None and oa.verdict != na.verdict:
                kind = "changed"
            else:
                kind = "unchanged"
            a_changes.append(
                AssertionChange(
                    assertion_id=aid,
                    requirement_id=rid,
                    change_kind=kind,
                    original_verdict=oa.verdict.value if oa else None,
                    new_verdict=na.verdict.value if na else None,
                )
            )

        if not spec_compatible:
            status = ComparisonStatus.INCOMPATIBLE_SPEC
            expl = "Specifications differ between original and reproduced runs."
        elif o_v is None and n_v == OracleVerdictKind.FAIL:
            status = ComparisonStatus.NEW_FAILURE
            regressed.append(rid)
            expl = "New requirement failure observed."
        elif o_v is None or n_v is None:
            status = ComparisonStatus.HISTORICAL_EVIDENCE_UNAVAILABLE
            inconclusive.append(rid)
            expl = "Requirement absent from one of the compared M4 reports."
        elif o_v == OracleVerdictKind.FAIL and n_v == OracleVerdictKind.PASS:
            status = ComparisonStatus.IMPROVED
            resolved.append(rid)
            expl = "M4 verdict improved from FAIL to PASS."
        elif o_v == OracleVerdictKind.FAIL and n_v == OracleVerdictKind.FAIL:
            status = ComparisonStatus.FAILURE_REPRODUCED
            persistent.append(rid)
            expl = "Original M4 FAIL verdict reproduced."
        elif o_v == OracleVerdictKind.PASS and n_v == OracleVerdictKind.FAIL:
            status = ComparisonStatus.REGRESSED
            regressed.append(rid)
            expl = "M4 verdict regressed from PASS to FAIL."
        elif o_v == n_v:
            status = ComparisonStatus.UNCHANGED
            expl = f"M4 verdict unchanged ({o_v.value})."
        else:
            status = ComparisonStatus.INCONCLUSIVE
            inconclusive.append(rid)
            expl = f"M4 verdict transitioned from {o_v.value} to {n_v.value}."

        req_changes.append(
            RequirementChange(
                requirement_id=rid,
                status=status,
                original_verdict=o_v.value if o_v else None,
                new_verdict=n_v.value if n_v else None,
                original_implementation_status=(
                    o_req.implementation_status.value if o_req else None
                ),
                new_implementation_status=(
                    n_req.implementation_status.value if n_req else None
                ),
                assertion_changes=tuple(a_changes),
                explanation=expl,
            )
        )

    if not spec_compatible:
        overall = ComparisonStatus.INCOMPATIBLE_SPEC
    elif regressed:
        overall = ComparisonStatus.REGRESSED
    elif persistent:
        overall = ComparisonStatus.FAILURE_REPRODUCED
    elif resolved:
        overall = ComparisonStatus.IMPROVED
    elif inconclusive:
        overall = ComparisonStatus.INCONCLUSIVE
    else:
        overall = ComparisonStatus.UNCHANGED

    payload = {
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "failure_case_id": original_failure_case.failure_case_id,
        "original_run_id": original_failure_case.run_workflow_id,
        "new_run_id": reproduction_result.new_run_workflow_id,
        "spec_compatible": spec_compatible,
        "overall_status": overall.value,
        "requirement_changes": [r.to_dict() for r in req_changes],
        "resolved_requirement_ids": resolved,
        "persistent_failure_ids": persistent,
        "regressed_requirement_ids": regressed,
        "inconclusive_ids": inconclusive,
        "unavailable_artifacts": list(sorted_unavailable),
    }
    sha = _compute_sha256(payload)

    return FailureComparisonReport(
        comparison_id=f"cmp-{original_failure_case.run_workflow_id}-{sha[:12]}",
        schema_version=COMPARISON_SCHEMA_VERSION,
        failure_case_id=original_failure_case.failure_case_id,
        original_run_id=original_failure_case.run_workflow_id,
        new_run_id=reproduction_result.new_run_workflow_id,
        spec_compatible=spec_compatible,
        overall_status=overall,
        requirement_changes=tuple(req_changes),
        resolved_requirement_ids=tuple(resolved),
        persistent_failure_ids=tuple(persistent),
        regressed_requirement_ids=tuple(regressed),
        inconclusive_ids=tuple(inconclusive),
        unavailable_artifacts=sorted_unavailable,
        comparison_sha256=sha,
    )
