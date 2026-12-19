"""Deterministic, evidence-linked diagnostic workflow generation (M11.4).

Transforms an immutable ``FailureCase`` (M11.2) and ``FaultLocalizationReport``
(M11.3) into an ordered, developer-facing investigation checklist without
modifying M4 verdicts, executing candidate code, or performing automatic repairs.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from featureguard.diagnostics.capture import _sanitize_text
from featureguard.diagnostics.config import DiagnosticLimits
from featureguard.diagnostics.localizer import (
    EvidenceGapKind,
    FaultEvidenceTier,
    FaultLocalizationReport,
)
from featureguard.diagnostics.models import FailureCase

DIAGNOSTIC_WORKFLOW_SCHEMA_VERSION = "1.0"


class WorkflowStepKind(StrEnum):
    """Category of developer investigation step in a diagnostic workflow."""

    REVIEW_REQUIREMENT = "review_requirement"
    REVIEW_M4_VERDICT = "review_m4_verdict"
    REVIEW_RUNTIME_EVIDENCE = "review_runtime_evidence"
    INSPECT_FAULT_CANDIDATE = "inspect_fault_candidate"
    INSPECT_STATE_EFFECT = "inspect_state_effect"
    INSPECT_VALIDATION_OR_PATH = "inspect_validation_or_path"
    REVIEW_EVIDENCE_GAP = "review_evidence_gap"
    COMPARE_EXPECTED_VS_OBSERVED = "compare_expected_vs_observed"
    RECORD_DEVELOPER_FINDINGS = "record_developer_findings"
    RERUN_VERIFICATION = "rerun_verification"


@dataclass(frozen=True)
class WorkflowGenerationDiagnostic:
    """Structured diagnostic emitted during workflow generation."""

    code: str
    message: str
    requirement_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "requirement_id": self.requirement_id,
        }


@dataclass(frozen=True)
class DiagnosticStep:
    """Immutable, evidence-linked investigation step for a developer."""

    step_id: str
    order: int
    kind: WorkflowStepKind
    requirement_id: str
    title: str
    instruction: str
    related_candidate_ids: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    relative_path: str = ""
    line_start: int | None = None
    uncertainty: str = ""
    optional: bool = False

    def __post_init__(self) -> None:
        if not self.step_id or not self.step_id.strip():
            raise ValueError("step_id must be a non-empty string.")
        if isinstance(self.order, bool) or not isinstance(self.order, int) or self.order <= 0:
            raise ValueError("order must be a positive integer.")
        if not self.evidence_refs:
            raise ValueError("Every DiagnosticStep must include at least one evidence_ref.")
        if self.relative_path and (":\\" in self.relative_path or self.relative_path.startswith("/")):
            raise ValueError(f"relative_path must be relative, got {self.relative_path!r}.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "order": self.order,
            "kind": self.kind.value,
            "requirement_id": self.requirement_id,
            "title": self.title,
            "instruction": self.instruction,
            "related_candidate_ids": list(self.related_candidate_ids),
            "evidence_refs": list(self.evidence_refs),
            "relative_path": self.relative_path,
            "line_start": self.line_start,
            "uncertainty": self.uncertainty,
            "optional": self.optional,
        }


@dataclass(frozen=True)
class DiagnosticWorkflow:
    """Immutable, deterministic investigation workflow (strictly advisory)."""

    workflow_id: str
    schema_version: str
    failure_case_id: str
    case_sha256: str
    localization_id: str
    localization_sha256: str
    steps: tuple[DiagnosticStep, ...]
    diagnostics: tuple[WorkflowGenerationDiagnostic, ...]
    is_complete: bool
    truncated: bool
    workflow_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "workflow_id": self.workflow_id,
            "schema_version": self.schema_version,
            "failure_case_id": self.failure_case_id,
            "case_sha256": self.case_sha256,
            "localization_id": self.localization_id,
            "localization_sha256": self.localization_sha256,
            "steps": [s.to_dict() for s in self.steps],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "is_complete": self.is_complete,
            "truncated": self.truncated,
            "workflow_sha256": self.workflow_sha256,
        }


def _compute_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def generate_diagnostic_workflow(
    failure_case: FailureCase,
    localization_report: FaultLocalizationReport,
    *,
    limits: DiagnosticLimits | None = None,
) -> DiagnosticWorkflow:
    """Generate a deterministic, evidence-linked ``DiagnosticWorkflow`` checklist.

    M4 verdicts remain authoritative and unchanged. FeatureGuard does not
    automatically modify candidate source code or rerun requests.
    """
    if not isinstance(failure_case, FailureCase):
        raise ValueError("failure_case must be a FailureCase instance.")
    if not isinstance(localization_report, FaultLocalizationReport):
        raise ValueError("localization_report must be a FaultLocalizationReport instance.")
    if localization_report.failure_case_id != failure_case.failure_case_id:
        raise ValueError(
            "localization_report.failure_case_id does not match failure_case.failure_case_id."
        )
    if localization_report.case_sha256 != failure_case.case_sha256:
        raise ValueError(
            "localization_report.case_sha256 does not match failure_case.case_sha256."
        )

    active_limits = limits if limits is not None else DiagnosticLimits()
    if not isinstance(active_limits, DiagnosticLimits):
        raise ValueError("limits must be a DiagnosticLimits instance.")

    steps: list[DiagnosticStep] = []
    diags: list[WorkflowGenerationDiagnostic] = []
    truncated = localization_report.truncated
    is_complete = localization_report.is_complete and failure_case.trace_available

    citations_by_req: dict[str, list[Any]] = {}
    for cit in failure_case.assertion_citations:
        citations_by_req.setdefault(cit.requirement_id, []).append(cit)

    def _add_step(
        *,
        kind: WorkflowStepKind,
        requirement_id: str,
        title: str,
        instruction: str,
        related_candidate_ids: tuple[str, ...] = (),
        evidence_refs: tuple[str, ...],
        relative_path: str = "",
        line_start: int | None = None,
        uncertainty: str = "",
        optional: bool = False,
    ) -> bool:
        nonlocal truncated, is_complete
        if len(steps) >= active_limits.max_workflow_steps:
            truncated = True
            is_complete = False
            if len(diags) < active_limits.max_diagnostics:
                diags.append(
                    WorkflowGenerationDiagnostic(
                        code="WORKFLOW_STEP_LIMIT_EXCEEDED",
                        message=f"Workflow step limit ({active_limits.max_workflow_steps}) reached.",
                        requirement_id=requirement_id,
                    )
                )
            return False
        order = len(steps) + 1
        safe_instruction, _ = _sanitize_text(instruction, active_limits.max_citation_chars * 2)
        safe_uncertainty, _ = _sanitize_text(uncertainty, active_limits.max_citation_chars)
        steps.append(
            DiagnosticStep(
                step_id=f"step:{failure_case.run_workflow_id}:{requirement_id}:{order}",
                order=order,
                kind=kind,
                requirement_id=requirement_id,
                title=title,
                instruction=safe_instruction or instruction,
                related_candidate_ids=related_candidate_ids,
                evidence_refs=evidence_refs,
                relative_path=relative_path,
                line_start=line_start,
                uncertainty=safe_uncertainty or "",
                optional=optional,
            )
        )
        return True

    for assessment in localization_report.assessments:
        req_id = assessment.requirement_id
        req_cits = citations_by_req.get(req_id, [])

        # 1. Review affected requirement
        _add_step(
            kind=WorkflowStepKind.REVIEW_REQUIREMENT,
            requirement_id=req_id,
            title=f"Review requirement {req_id}",
            instruction=f"Re-read the expected behaviour and constraints for '{req_id}' from specification '{failure_case.spec_id or 'unspecified'}'.",
            evidence_refs=(req_id, failure_case.failure_case_id),
        )

        # 2. Review authoritative M4 verdict and failed/inconclusive assertions
        assertion_refs = tuple(c.assertion_id for c in req_cits) or (failure_case.failure_case_id,)
        _add_step(
            kind=WorkflowStepKind.REVIEW_M4_VERDICT,
            requirement_id=req_id,
            title=f"Review authoritative M4 verdict for {req_id}",
            instruction=f"{assessment.m4_verdict_summary} Failed/inconclusive assertions: {', '.join(assertion_refs)}.",
            evidence_refs=assertion_refs,
            uncertainty="M4 remains the sole verification verdict authority.",
        )

        # 3. Review available runtime evidence (and explicitly note missing trace)
        if req_cits:
            detail_preview = "; ".join(
                f"{c.assertion_id}={c.verdict.value}"
                + (f" (HTTP {c.status_code})" if c.status_code is not None else "")
                for c in req_cits[:4]
            )
            _add_step(
                kind=WorkflowStepKind.REVIEW_RUNTIME_EVIDENCE,
                requirement_id=req_id,
                title=f"Inspect redacted runtime citations for {req_id}",
                instruction=f"Examine recorded assertion observations: {detail_preview}.",
                evidence_refs=tuple(c.assertion_id for c in req_cits),
                uncertainty=(
                    "Full historical ExecutionTrace is unavailable; only redacted M4 citations are preserved."
                    if not failure_case.trace_available
                    else ""
                ),
            )

        # 4. Inspect highest-ranked code fault candidates (structural / hypothesis)
        code_candidates = [c for c in assessment.candidates if c.relative_path]
        # Prefer structurally supported candidates (e.g. read-without-mutation) before general hypotheses
        code_candidates.sort(
            key=lambda c: (
                0 if c.tier == FaultEvidenceTier.STRUCTURALLY_SUPPORTED else 1,
                c.rank,
            )
        )
        for cand in code_candidates[:5]:
            step_kind = (
                WorkflowStepKind.INSPECT_STATE_EFFECT
                if cand.tier == FaultEvidenceTier.STRUCTURALLY_SUPPORTED
                and any("state" in r.lower() or "mutation" in r.lower() for r in cand.reasons)
                else (
                    WorkflowStepKind.INSPECT_VALIDATION_OR_PATH
                    if cand.tier == FaultEvidenceTier.STRUCTURALLY_SUPPORTED
                    else WorkflowStepKind.INSPECT_FAULT_CANDIDATE
                )
            )
            loc_str = f"{cand.relative_path}:{cand.line_start}" if cand.line_start else cand.relative_path
            _add_step(
                kind=step_kind,
                requirement_id=req_id,
                title=f"Inspect {cand.symbol_id or loc_str} ({cand.tier.value})",
                instruction=f"Inspect '{loc_str}'. Reasons: {'; '.join(cand.reasons)}",
                related_candidate_ids=(cand.candidate_id,),
                evidence_refs=cand.evidence_refs or (cand.candidate_id,),
                relative_path=cand.relative_path,
                line_start=cand.line_start,
                uncertainty=cand.uncertainty_reason or "Static structural evidence does not prove runtime root cause.",
            )

        # 5. Review explicit evidence gaps (missing mutation, missing trace, dynamic calls, truncation)
        for gap in assessment.gaps:
            gap_uncertainty = (
                "Full historical ExecutionTrace is unavailable."
                if gap.kind == EvidenceGapKind.MISSING_EXECUTION_TRACE
                else "Absence or truncation of static evidence does not prove a defect."
            )
            _add_step(
                kind=WorkflowStepKind.REVIEW_EVIDENCE_GAP,
                requirement_id=req_id,
                title=f"Review evidence gap: {gap.kind.value}",
                instruction=gap.message,
                evidence_refs=(gap.kind.value, localization_report.localization_id),
                uncertainty=gap_uncertainty,
                optional=gap.kind == EvidenceGapKind.UPSTREAM_TRUNCATED,
            )

        # 6. Compare expected vs observed & record findings
        _add_step(
            kind=WorkflowStepKind.COMPARE_EXPECTED_VS_OBSERVED,
            requirement_id=req_id,
            title=f"Compare expected vs observed behaviour for {req_id}",
            instruction="Compare the requirement's expected outcome against M4 runtime observations and inspected code paths before deciding on any change.",
            evidence_refs=(req_id, localization_report.localization_id),
            uncertainty="Root cause must be confirmed by the developer, not inferred solely from static ranking.",
        )
        _add_step(
            kind=WorkflowStepKind.RECORD_DEVELOPER_FINDINGS,
            requirement_id=req_id,
            title=f"Record findings for {req_id}",
            instruction="Document the confirmed root cause (or remaining ambiguity) before modifying candidate source code.",
            evidence_refs=(req_id, failure_case.failure_case_id),
            optional=True,
        )
        _add_step(
            kind=WorkflowStepKind.RERUN_VERIFICATION,
            requirement_id=req_id,
            title=f"Re-run approved verification for {req_id}",
            instruction="After making a developer-controlled fix, re-run the approved FeatureGuard verification workflow manually so M4 can re-evaluate.",
            evidence_refs=(req_id, failure_case.run_workflow_id),
            uncertainty="Only a new M4 verification run can establish whether the failure is resolved.",
            optional=True,
        )

    payload = {
        "schema_version": DIAGNOSTIC_WORKFLOW_SCHEMA_VERSION,
        "failure_case_id": failure_case.failure_case_id,
        "case_sha256": failure_case.case_sha256,
        "localization_id": localization_report.localization_id,
        "localization_sha256": localization_report.report_sha256,
        "steps": [s.to_dict() for s in steps],
        "diagnostics": [d.to_dict() for d in diags],
        "is_complete": is_complete,
        "truncated": truncated,
    }
    workflow_sha256 = _compute_sha256(payload)
    workflow_id = f"dw-{failure_case.run_workflow_id}-{workflow_sha256[:12]}"

    return DiagnosticWorkflow(
        workflow_id=workflow_id,
        schema_version=DIAGNOSTIC_WORKFLOW_SCHEMA_VERSION,
        failure_case_id=failure_case.failure_case_id,
        case_sha256=failure_case.case_sha256,
        localization_id=localization_report.localization_id,
        localization_sha256=localization_report.report_sha256,
        steps=tuple(steps),
        diagnostics=tuple(diags),
        is_complete=is_complete,
        truncated=truncated,
        workflow_sha256=workflow_sha256,
    )
