"""Deterministic, advisory fault localization for FeatureGuard M11.3.

Correlates an immutable M11.2 ``FailureCase`` with optional M10
``DeepCodeAnalysisResult`` evidence to produce deterministically ranked,
explainable fault-location candidates without executing candidate code,
performing HTTP requests, or overriding M4 verification verdicts.
"""

from __future__ import annotations

import hashlib
import json
from collections import deque
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from featureguard.code_intel.call_graph import CallRelationshipKind, ResolutionClassification
from featureguard.code_intel.evidence_mapper import EvidenceGapKind as M10EvidenceGapKind
from featureguard.code_intel.pipeline import DeepCodeAnalysisResult
from featureguard.diagnostics.capture import _sanitize_text
from featureguard.diagnostics.config import DiagnosticLimits
from featureguard.diagnostics.models import FailureCase

FAULT_LOCALIZATION_SCHEMA_VERSION = "1.0"


class FaultEvidenceTier(StrEnum):
    """Categorical evidence strength tier for a fault-location candidate."""

    DIRECT_RUNTIME_FAILURE = "direct_runtime_failure"
    STRUCTURALLY_SUPPORTED = "structurally_supported"
    PLAUSIBLE_HYPOTHESIS = "plausible_hypothesis"
    UNRESOLVED_UNKNOWN = "unresolved_unknown"


_TIER_SORT_ORDER: dict[FaultEvidenceTier, int] = {
    FaultEvidenceTier.DIRECT_RUNTIME_FAILURE: 0,
    FaultEvidenceTier.STRUCTURALLY_SUPPORTED: 1,
    FaultEvidenceTier.PLAUSIBLE_HYPOTHESIS: 2,
    FaultEvidenceTier.UNRESOLVED_UNKNOWN: 3,
}


class EvidenceGapKind(StrEnum):
    """Kind of missing, inconclusive, or unresolved diagnostic evidence."""

    NO_DEEP_ANALYSIS = "no_deep_analysis"
    NO_CODE_LOCATION = "no_code_location"
    MISSING_STATE_MUTATION = "missing_state_mutation"
    MISSING_VALIDATION = "missing_validation"
    UNRESOLVED_DYNAMIC_CALL = "unresolved_dynamic_call"
    MISSING_EXECUTION_TRACE = "missing_execution_trace"
    UPSTREAM_TRUNCATED = "upstream_truncated"
    NO_REQUIREMENT_MAPPING = "no_requirement_mapping"


@dataclass(frozen=True)
class EvidenceGap:
    """Explicitly recorded gap or uncertainty during fault localization."""

    kind: EvidenceGapKind
    message: str
    requirement_id: str
    symbol_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "message": self.message,
            "requirement_id": self.requirement_id,
            "symbol_id": self.symbol_id,
        }


@dataclass(frozen=True)
class FaultLocationCandidate:
    """Immutable, explainable candidate fault location (strictly advisory)."""

    candidate_id: str
    rank: int
    requirement_id: str
    tier: FaultEvidenceTier
    symbol_id: str | None
    module_name: str
    relative_path: str
    line_start: int | None
    line_end: int | None
    reasons: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    uncertainty_reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "rank": self.rank,
            "requirement_id": self.requirement_id,
            "tier": self.tier.value,
            "symbol_id": self.symbol_id,
            "module_name": self.module_name,
            "relative_path": self.relative_path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "reasons": list(self.reasons),
            "evidence_refs": list(self.evidence_refs),
            "uncertainty_reason": self.uncertainty_reason,
        }


@dataclass(frozen=True)
class RequirementFaultAssessment:
    """Advisory fault-localization assessment for a single failed/inconclusive requirement."""

    requirement_id: str
    m4_verdict_summary: str
    candidates: tuple[FaultLocationCandidate, ...]
    gaps: tuple[EvidenceGap, ...]
    is_complete: bool
    truncated: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "m4_verdict_summary": self.m4_verdict_summary,
            "candidates": [c.to_dict() for c in self.candidates],
            "gaps": [g.to_dict() for g in self.gaps],
            "is_complete": self.is_complete,
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class FaultLocalizationReport:
    """Immutable, deterministic report produced by M11.3 fault localization."""

    localization_id: str
    schema_version: str
    failure_case_id: str
    case_sha256: str
    deep_analysis_sha256: str | None
    assessments: tuple[RequirementFaultAssessment, ...]
    is_complete: bool
    truncated: bool
    report_sha256: str

    def assessment_for_requirement(
        self, requirement_id: str
    ) -> RequirementFaultAssessment | None:
        """Return the ``RequirementFaultAssessment`` for ``requirement_id``, if present."""
        for assessment in self.assessments:
            if assessment.requirement_id == requirement_id:
                return assessment
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "localization_id": self.localization_id,
            "schema_version": self.schema_version,
            "failure_case_id": self.failure_case_id,
            "case_sha256": self.case_sha256,
            "deep_analysis_sha256": self.deep_analysis_sha256,
            "assessments": [a.to_dict() for a in self.assessments],
            "is_complete": self.is_complete,
            "truncated": self.truncated,
            "report_sha256": self.report_sha256,
        }


def _compute_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class _DraftCandidate:
    tier: FaultEvidenceTier
    symbol_id: str | None
    module_name: str
    relative_path: str
    line_start: int | None
    line_end: int | None
    reasons: list[str]
    evidence_refs: list[str]
    uncertainty_reason: str


def _merge_candidate(
    buckets: dict[tuple[str | None, str, int | None], _DraftCandidate],
    *,
    tier: FaultEvidenceTier,
    symbol_id: str | None,
    module_name: str,
    relative_path: str,
    line_start: int | None,
    line_end: int | None,
    reason: str,
    ref: str,
    uncertainty_reason: str = "",
) -> None:
    key = (symbol_id, relative_path, line_start)
    existing = buckets.get(key)
    if existing is None:
        buckets[key] = _DraftCandidate(
            tier=tier,
            symbol_id=symbol_id,
            module_name=module_name,
            relative_path=relative_path,
            line_start=line_start,
            line_end=line_end,
            reasons=[reason],
            evidence_refs=[ref] if ref else [],
            uncertainty_reason=uncertainty_reason,
        )
        return
    if _TIER_SORT_ORDER[tier] < _TIER_SORT_ORDER[existing.tier]:
        existing.tier = tier
    if reason not in existing.reasons:
        existing.reasons.append(reason)
    if ref and ref not in existing.evidence_refs:
        existing.evidence_refs.append(ref)
    if not existing.uncertainty_reason and uncertainty_reason:
        existing.uncertainty_reason = uncertainty_reason


def localize_faults(
    failure_case: FailureCase,
    *,
    deep_analysis: DeepCodeAnalysisResult | None = None,
    limits: DiagnosticLimits | None = None,
) -> FaultLocalizationReport:
    """Deterministically localize plausible fault locations for a ``FailureCase``.

    M4 verdicts remain authoritative and are never modified. Static code
    intelligence is strictly advisory and never proves runtime root cause.
    """
    if not isinstance(failure_case, FailureCase):
        raise ValueError("failure_case must be a FailureCase instance.")
    if deep_analysis is not None and not isinstance(deep_analysis, DeepCodeAnalysisResult):
        raise ValueError("deep_analysis must be a DeepCodeAnalysisResult instance or None.")
    active_limits = limits if limits is not None else DiagnosticLimits()
    if not isinstance(active_limits, DiagnosticLimits):
        raise ValueError("limits must be a DiagnosticLimits instance.")

    target_reqs: list[tuple[str, str]] = [
        (rid, "fail") for rid in failure_case.failed_requirement_ids
    ] + [(rid, "inconclusive") for rid in failure_case.inconclusive_requirement_ids]
    target_reqs.sort(key=lambda pair: pair[0])

    citations_by_req: dict[str, list[Any]] = {}
    for cit in failure_case.assertion_citations:
        citations_by_req.setdefault(cit.requirement_id, []).append(cit)

    deep_truncated = deep_analysis.truncated if deep_analysis is not None else False
    overall_truncated = deep_truncated
    overall_complete = (
        failure_case.trace_available
        and (deep_analysis.is_complete if deep_analysis is not None else False)
        and not overall_truncated
    )

    sym_by_id = (
        {s.symbol_id: s for s in deep_analysis.codebase_index.symbols}
        if deep_analysis is not None
        else {}
    )

    assessments: list[RequirementFaultAssessment] = []
    for req_id, m4_label in target_reqs:
        buckets: dict[tuple[str | None, str, int | None], _DraftCandidate] = {}
        gaps: list[EvidenceGap] = []
        req_truncated = deep_truncated
        req_complete = failure_case.trace_available and not deep_truncated

        if not failure_case.trace_available:
            req_complete = False
            gaps.append(
                EvidenceGap(
                    kind=EvidenceGapKind.MISSING_EXECUTION_TRACE,
                    message="Full historical ExecutionTrace is unavailable; localization uses redacted citations and static analysis only.",
                    requirement_id=req_id,
                )
            )

        if deep_truncated:
            req_complete = False
            gaps.append(
                EvidenceGap(
                    kind=EvidenceGapKind.UPSTREAM_TRUNCATED,
                    message="Upstream M10 deep analysis was truncated; fault localization may be incomplete.",
                    requirement_id=req_id,
                )
            )

        # A. Direct M4 runtime assertion evidence (never fabricates source locations)
        req_cits = citations_by_req.get(req_id, [])
        if req_cits:
            cit_refs = [c.assertion_id for c in req_cits]
            cit_summary_parts = []
            for c in req_cits[:4]:
                safe_detail, _ = _sanitize_text(c.detail, active_limits.max_citation_chars)
                status_part = f"HTTP {c.status_code}" if c.status_code is not None else c.verdict.value
                cit_summary_parts.append(f"{c.assertion_id} ({status_part}): {safe_detail}")
            _merge_candidate(
                buckets,
                tier=FaultEvidenceTier.DIRECT_RUNTIME_FAILURE,
                symbol_id=None,
                module_name="",
                relative_path="",
                line_start=None,
                line_end=None,
                reason="Direct M4 runtime observation: " + "; ".join(cit_summary_parts),
                ref=",".join(cit_refs),
                uncertainty_reason="Runtime citation does not include source file/line coordinates.",
            )

        # B. M10 Structural Correlation
        if deep_analysis is None:
            req_complete = False
            gaps.append(
                EvidenceGap(
                    kind=EvidenceGapKind.NO_DEEP_ANALYSIS,
                    message="No M10 DeepCodeAnalysisResult supplied; code-level localization skipped.",
                    requirement_id=req_id,
                )
            )
        elif deep_analysis.evidence_mapping is None:
            req_complete = False
            gaps.append(
                EvidenceGap(
                    kind=EvidenceGapKind.NO_REQUIREMENT_MAPPING,
                    message="M10 DeepCodeAnalysisResult does not include a requirement EvidenceMappingReport.",
                    requirement_id=req_id,
                )
            )
        else:
            ev_assess = deep_analysis.evidence_mapping.assessment_for_requirement(req_id)
            if ev_assess is None or not ev_assess.relevant_symbol_ids:
                req_complete = False
                gaps.append(
                    EvidenceGap(
                        kind=EvidenceGapKind.NO_CODE_LOCATION,
                        message=f"No relevant code symbols mapped for requirement '{req_id}'.",
                        requirement_id=req_id,
                    )
                )
            else:
                has_missing_mut = any(
                    g.kind == M10EvidenceGapKind.MISSING_STATE_MUTATION for g in ev_assess.gaps
                )
                has_missing_val = any(
                    g.kind == M10EvidenceGapKind.MISSING_VALIDATION for g in ev_assess.gaps
                )
                if has_missing_mut:
                    gaps.append(
                        EvidenceGap(
                            kind=EvidenceGapKind.MISSING_STATE_MUTATION,
                            message="Requirement implies state modification, but no STATE_MUTATION was found in the mapped call neighborhood.",
                            requirement_id=req_id,
                        )
                    )
                if has_missing_val:
                    gaps.append(
                        EvidenceGap(
                            kind=EvidenceGapKind.MISSING_VALIDATION,
                            message="Requirement mentions validation/rejection, but no VALIDATION node was found in the mapped call neighborhood.",
                            requirement_id=req_id,
                        )
                    )

                # Seed symbols from M10.6 evidence mapping
                for sid in ev_assess.relevant_symbol_ids:
                    sym = sym_by_id.get(sid)
                    if sym is None:
                        continue
                    reads = deep_analysis.data_flow.state_reads_in_symbol(sid)
                    muts = deep_analysis.data_flow.state_mutations_in_symbol(sid)
                    ep_sum = deep_analysis.exec_paths.summary_for_symbol(sid)

                    if has_missing_mut and reads and not muts:
                        _merge_candidate(
                            buckets,
                            tier=FaultEvidenceTier.STRUCTURALLY_SUPPORTED,
                            symbol_id=sym.symbol_id,
                            module_name=sym.module_name,
                            relative_path=sym.location.relative_path,
                            line_start=sym.location.line_start,
                            line_end=sym.location.line_end,
                            reason=(
                                f"Read-only state operation(s) detected in '{sym.qualified_name}' "
                                "without any STATE_MUTATION, matching missing-mutation gap."
                            ),
                            ref=ev_assess.assessment_id,
                            uncertainty_reason="Advisory static hypothesis; confirm against runtime behaviour.",
                        )
                    elif ep_sum is not None and (ep_sum.raises or ep_sum.early_returns > 0):
                        _merge_candidate(
                            buckets,
                            tier=FaultEvidenceTier.STRUCTURALLY_SUPPORTED,
                            symbol_id=sym.symbol_id,
                            module_name=sym.module_name,
                            relative_path=sym.location.relative_path,
                            line_start=sym.location.line_start,
                            line_end=sym.location.line_end,
                            reason=(
                                f"Symbol '{sym.qualified_name}' contains {len(ep_sum.raises)} raise(s) "
                                f"and {ep_sum.early_returns} early return(s) on mapped execution paths."
                            ),
                            ref=ep_sum.summary_id,
                            uncertainty_reason="Static path presence does not prove runtime execution.",
                        )
                    else:
                        _merge_candidate(
                            buckets,
                            tier=FaultEvidenceTier.PLAUSIBLE_HYPOTHESIS,
                            symbol_id=sym.symbol_id,
                            module_name=sym.module_name,
                            relative_path=sym.location.relative_path,
                            line_start=sym.location.line_start,
                            line_end=sym.location.line_end,
                            reason=f"Mapped to requirement '{req_id}' via M10.6 evidence mapping.",
                            ref=ev_assess.assessment_id,
                            uncertainty_reason="Plausible static location; requires developer inspection.",
                        )

                # Bounded M10.3 CallGraph expansion with cycle detection
                visited: set[str] = set(ev_assess.relevant_symbol_ids)
                queue: deque[tuple[str, int]] = deque(
                    (sid, 0) for sid in sorted(ev_assess.relevant_symbol_ids)
                )
                while queue:
                    curr_id, depth = queue.popleft()
                    if depth >= active_limits.max_localization_depth:
                        continue
                    for edge in deep_analysis.call_graph.outgoing_edges(curr_id):
                        if edge.classification == ResolutionClassification.UNRESOLVED_DYNAMIC:
                            req_complete = False
                            gaps.append(
                                EvidenceGap(
                                    kind=EvidenceGapKind.UNRESOLVED_DYNAMIC_CALL,
                                    message=f"Unresolved dynamic call '{edge.call_expression}' encountered during expansion.",
                                    requirement_id=req_id,
                                    symbol_id=curr_id,
                                )
                            )
                            continue
                        if edge.relationship_kind in {
                            CallRelationshipKind.FRAMEWORK_ROUTE_BINDING,
                            CallRelationshipKind.ROUTER_REGISTRATION,
                        }:
                            continue
                        callee_id = edge.callee_symbol_id
                        if callee_id is None or callee_id in visited:
                            continue
                        visited.add(callee_id)
                        queue.append((callee_id, depth + 1))
                        c_sym = sym_by_id.get(callee_id)
                        if c_sym is not None:
                            _merge_candidate(
                                buckets,
                                tier=FaultEvidenceTier.PLAUSIBLE_HYPOTHESIS,
                                symbol_id=c_sym.symbol_id,
                                module_name=c_sym.module_name,
                                relative_path=c_sym.location.relative_path,
                                line_start=c_sym.location.line_start,
                                line_end=c_sym.location.line_end,
                                reason=(
                                    f"Reachable callee (depth {depth + 1}) via call graph edge "
                                    f"'{edge.call_expression}'."
                                ),
                                ref=edge.edge_id,
                                uncertainty_reason="Indirect structural dependency; may not cause failure.",
                            )

        # Deterministic ranking
        ordered = sorted(
            buckets.values(),
            key=lambda d: (
                _TIER_SORT_ORDER[d.tier],
                -len(d.reasons),
                d.relative_path,
                d.line_start or 0,
                d.symbol_id or "",
            ),
        )
        if len(ordered) > active_limits.max_candidates_per_req:
            req_truncated = True
            req_complete = False
            ordered = ordered[: active_limits.max_candidates_per_req]

        # Deduplicate gaps deterministically & respect diagnostic limit
        unique_gaps = sorted(
            {(g.kind, g.message, g.requirement_id, g.symbol_id): g for g in gaps}.values(),
            key=lambda g: (g.kind.value, g.symbol_id or "", g.message),
        )
        if len(unique_gaps) > active_limits.max_diagnostics:
            req_truncated = True
            req_complete = False
            unique_gaps = unique_gaps[: active_limits.max_diagnostics]

        final_candidates = tuple(
            FaultLocationCandidate(
                candidate_id=f"flc:{req_id}:{idx}:{d.symbol_id or 'runtime'}",
                rank=idx,
                requirement_id=req_id,
                tier=d.tier,
                symbol_id=d.symbol_id,
                module_name=d.module_name,
                relative_path=d.relative_path,
                line_start=d.line_start,
                line_end=d.line_end,
                reasons=tuple(d.reasons),
                evidence_refs=tuple(sorted(set(d.evidence_refs))),
                uncertainty_reason=d.uncertainty_reason,
            )
            for idx, d in enumerate(ordered, start=1)
        )

        if req_truncated:
            overall_truncated = True
        if not req_complete:
            overall_complete = False

        assessments.append(
            RequirementFaultAssessment(
                requirement_id=req_id,
                m4_verdict_summary=f"M4 authoritative status: {m4_label} (unchanged by localization).",
                candidates=final_candidates,
                gaps=tuple(unique_gaps),
                is_complete=req_complete,
                truncated=req_truncated,
            )
        )

    deep_sha = deep_analysis.pipeline_sha256 if deep_analysis is not None else None
    report_payload = {
        "schema_version": FAULT_LOCALIZATION_SCHEMA_VERSION,
        "failure_case_id": failure_case.failure_case_id,
        "case_sha256": failure_case.case_sha256,
        "deep_analysis_sha256": deep_sha,
        "assessments": [a.to_dict() for a in assessments],
        "is_complete": overall_complete,
        "truncated": overall_truncated,
    }
    report_sha256 = _compute_sha256(report_payload)
    loc_id = f"flr-{failure_case.run_workflow_id}-{report_sha256[:12]}"

    return FaultLocalizationReport(
        localization_id=loc_id,
        schema_version=FAULT_LOCALIZATION_SCHEMA_VERSION,
        failure_case_id=failure_case.failure_case_id,
        case_sha256=failure_case.case_sha256,
        deep_analysis_sha256=deep_sha,
        assessments=tuple(assessments),
        is_complete=overall_complete,
        truncated=overall_truncated,
        report_sha256=report_sha256,
    )
