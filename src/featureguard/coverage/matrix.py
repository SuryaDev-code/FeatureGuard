"""Deterministic, read-only Requirement-to-Evidence Coverage Matrix (M18.5).

Joins M3 specs, M4 VerificationReports/OracleMappings, M2 ExecutionTraces,
and optional M5/M10 static evidence or M6 generated scenarios into a unified
advisory CoverageMatrix.

Hard invariants:
    - Never recalculates or modifies any M4 verdict or implementation status.
    - Static code intelligence (M5/M10) stays STATIC_ONLY_UNEXERCISED.
    - Generated but unexecuted M6 scenarios stay UNEXERCISED.
    - Missing/unknown links remain UNKNOWN or UNEXERCISED (never guessed).
    - Zero raw response bodies, headers, credentials, or secrets persisted.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from featureguard.coverage.assertion_quality import classify_assertion_strength
from featureguard.coverage.config import CoverageLimits, SufficiencyThresholds
from featureguard.coverage.models import (
    COVERAGE_SCHEMA_VERSION,
    AssertionStrength,
    ClaimCoverageEntry,
    CoverageDimension,
    CoverageEvidenceRef,
    CoverageGap,
    CoverageGapKind,
    CoverageMatrix,
    CoverageStatus,
    EvidenceLayer,
    EvidenceSufficiency,
    RequirementCoverageReport,
    compute_coverage_id,
)
from featureguard.models import ExecutionTrace
from featureguard.oracle.models import (
    AssertionResult,
    OracleAssertion,
    OracleMapping,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.requirements.models import AtomicRequirement, ExpectedBehaviourSpec
from featureguard.requirements.validator import is_authoritative_claim

_STRENGTH_RANK: dict[AssertionStrength, int] = {
    AssertionStrength.WEAK: 1,
    AssertionStrength.MODERATE: 2,
    AssertionStrength.STRONG: 3,
}


def _authoritative_claim_refs(req: AtomicRequirement) -> tuple[str, ...]:
    refs: list[str] = []
    for idx, c in enumerate(req.expected_outcomes):
        if is_authoritative_claim(c):
            refs.append(f"expected_outcomes[{idx}]")
    for idx, c in enumerate(req.constraints):
        if is_authoritative_claim(c):
            refs.append(f"constraints[{idx}]")
    return tuple(refs)


def _index_assertions(mapping: OracleMapping | None) -> dict[str, OracleAssertion]:
    if mapping is None:
        return {}
    by_id: dict[str, OracleAssertion] = {}
    for binding in mapping.bindings:
        for a in (*binding.setup_assertions, *binding.target_assertions):
            by_id[a.assertion_id] = a
    for gbind in mapping.global_invariant_bindings:
        for a in gbind.assertions:
            by_id[a.assertion_id] = a
    return by_id


def _index_results(
    rr: RequirementVerificationResult | None,
) -> dict[str, list[AssertionResult]]:
    if rr is None:
        return {}
    by_claim: dict[str, list[AssertionResult]] = {}
    for ar in (*rr.target_assertion_results, *rr.setup_assertion_results):
        by_claim.setdefault(ar.claim_ref, []).append(ar)
    return by_claim


def _collect_executed_sequence_ids(
    traces: Sequence[ExecutionTrace] | None,
    report: VerificationReport,
) -> set[str]:
    ids = set(report.trace_sequence_ids)
    if traces:
        for tr in traces:
            if tr.observations and not tr.aborted:
                ids.add(tr.sequence_id)
    return ids


def _extract_static_unexercised_gaps(
    static_report: Any | None,
    req_ids: set[str],
    runtime_covered_req_ids: set[str],
) -> list[CoverageGap]:
    """Extract strictly advisory STATIC_ONLY_PATH gaps without promoting static evidence."""
    if static_report is None:
        return []
    assessments = getattr(static_report, "assessments", None) or getattr(
        static_report, "requirement_assessments", None
    )
    if not assessments:
        return []
    gaps: list[CoverageGap] = []
    for item in assessments:
        rid = getattr(item, "requirement_id", None)
        if not rid or rid not in req_ids or rid in runtime_covered_req_ids:
            continue
        gaps.append(
            CoverageGap(
                gap_id=compute_coverage_id("gap", "static_only", str(rid)),
                kind=CoverageGapKind.STATIC_ONLY_PATH,
                dimension=CoverageDimension.STATIC_PATH,
                requirement_id=str(rid),
                claim_ref=None,
                description=(
                    f"Static analysis mapped code to '{rid}', but no runtime execution trace "
                    "exercised this requirement (STATIC_ONLY_UNEXERCISED)."
                ),
                evidence_layer=EvidenceLayer.STATIC_ADVISORY,
            )
        )
    return gaps


def _extract_unexecuted_scenario_gaps(
    scenarios: Sequence[Any] | None,
    executed_seq_ids: set[str],
) -> list[CoverageGap]:
    if not scenarios:
        return []
    gaps: list[CoverageGap] = []
    for scn in sorted(scenarios, key=lambda s: getattr(s, "scenario_id", "")):
        sid = getattr(scn, "scenario_id", None)
        if not sid or sid in executed_seq_ids:
            continue
        gaps.append(
            CoverageGap(
                gap_id=compute_coverage_id("gap", "unexec_scn", str(sid)),
                kind=CoverageGapKind.UNEXERCISED_TRANSITION,
                dimension=CoverageDimension.SCENARIO,
                requirement_id=None,
                claim_ref=None,
                description=(
                    f"Generated scenario '{sid}' has no matching runtime ExecutionTrace "
                    "(planned, not executed)."
                ),
                evidence_layer=EvidenceLayer.UNKNOWN,
            )
        )
    return gaps


def build_coverage_matrix(
    spec: ExpectedBehaviourSpec,
    report: VerificationReport,
    *,
    oracle_mapping: OracleMapping | None = None,
    persisted_assertion_meta: Any | None = None,
    traces: Sequence[ExecutionTrace] | None = None,
    static_evidence_report: Any | None = None,
    planned_scenarios: Sequence[Any] | None = None,
    claim_kinds: Mapping[str, str] | None = None,
    negative_assertion_ids: frozenset[str] = frozenset(),
    limits: CoverageLimits | None = None,
    thresholds: SufficiencyThresholds | None = None,
) -> CoverageMatrix:
    """Build a deterministic, advisory ``CoverageMatrix`` without altering M4 verdicts."""
    active_limits = limits or CoverageLimits()
    active_thresholds = thresholds or SufficiencyThresholds()
    ck_map = claim_kinds or {}

    warnings: list[str] = []
    if oracle_mapping is not None and oracle_mapping.spec_id != spec.spec_id:
        warnings.append(
            f"OracleMapping.spec_id ({oracle_mapping.spec_id!r}) differs from spec.spec_id ({spec.spec_id!r}); "
            "mapping assertions ignored to prevent cross-spec conflation."
        )
        assertions_by_id: dict[str, OracleAssertion] = {}
    else:
        assertions_by_id = _index_assertions(oracle_mapping)

    persisted_meta_by_id: dict[str, Any] = {}
    if persisted_assertion_meta is not None:
        for meta in getattr(persisted_assertion_meta, "assertions", ()):
            persisted_meta_by_id[meta.assertion_id] = meta

    results_by_req: dict[str, RequirementVerificationResult] = {
        r.requirement_id: r for r in report.requirement_results
    }
    executed_seq_ids = _collect_executed_sequence_ids(traces, report)
    aborted_seq_ids = {t.sequence_id for t in (traces or ()) if t.aborted}

    req_reports: list[RequirementCoverageReport] = []
    all_gaps: list[CoverageGap] = []
    runtime_covered_req_ids: set[str] = set()
    truncated = False

    ordered_reqs = sorted(spec.requirements, key=lambda r: r.requirement_id)
    if len(ordered_reqs) > active_limits.max_requirements:
        ordered_reqs = ordered_reqs[: active_limits.max_requirements]
        truncated = True

    for req in ordered_reqs:
        rr = results_by_req.get(req.requirement_id)
        m4_verdict = rr.verdict.value if rr is not None else OracleVerdictKind.INSUFFICIENT_EVIDENCE.value
        m4_impl = rr.implementation_status.value if rr is not None else "unverified"
        auth_refs = _authoritative_claim_refs(req)
        results_by_claim = _index_results(rr)

        claim_entries: list[ClaimCoverageEntry] = []
        req_gaps: list[CoverageGap] = []
        weak_n = 0
        mod_n = 0
        strong_n = 0
        any_runtime = False
        any_redacted_or_insufficient = False
        all_claims_covered = bool(auth_refs)
        weak_for_typed_claim = False

        for claim_ref in auth_refs:
            claim_results = results_by_claim.get(claim_ref, [])
            if not claim_results:
                all_claims_covered = False
                claim_entries.append(
                    ClaimCoverageEntry(
                        requirement_id=req.requirement_id,
                        claim_ref=claim_ref,
                        status=CoverageStatus.UNEXERCISED,
                        strongest_assertion=None,
                        evidence_layer=EvidenceLayer.UNKNOWN,
                        reasons=("No runtime assertion mapped to this authoritative claim.",),
                    )
                )
                req_gaps.append(
                    CoverageGap(
                        gap_id=compute_coverage_id("gap", "unex", req.requirement_id, claim_ref),
                        kind=CoverageGapKind.UNEXERCISED_CLAIM,
                        dimension=CoverageDimension.ATOMIC_CLAIM,
                        requirement_id=req.requirement_id,
                        claim_ref=claim_ref,
                        description=f"Authoritative claim '{claim_ref}' has no mapped runtime assertion.",
                        evidence_layer=EvidenceLayer.UNKNOWN,
                    )
                )
                continue

            any_runtime = True
            refs: list[CoverageEvidenceRef] = []
            a_ids: list[str] = []
            strengths: list[AssertionStrength] = []
            reasons: list[str] = []
            claim_insufficient = False
            claim_has_pass = False

            for ar in sorted(claim_results, key=lambda x: x.assertion_id):
                a_ids.append(ar.assertion_id)
                ev = ar.evidence
                seq_id = ev.sequence_id if ev is not None else None
                step_id = ev.step_id if ev is not None else None
                refs.append(
                    CoverageEvidenceRef(
                        ref_id=compute_coverage_id("ref", ar.assertion_id, seq_id or "none"),
                        layer=EvidenceLayer.RUNTIME_OBSERVED,
                        source_kind="m4_assertion",
                        sequence_id=seq_id,
                        step_id=step_id,
                        assertion_id=ar.assertion_id,
                    )
                )
                if ar.redacted_placeholder_observed or ar.verdict is OracleVerdictKind.INSUFFICIENT_EVIDENCE:
                    claim_insufficient = True
                    any_redacted_or_insufficient = True
                    gap_kind = (
                        CoverageGapKind.REDACTED_EVIDENCE
                        if ar.redacted_placeholder_observed
                        else CoverageGapKind.ABORTED_OR_INCOMPLETE_TRACE
                    )
                    req_gaps.append(
                        CoverageGap(
                            gap_id=compute_coverage_id("gap", gap_kind.value, req.requirement_id, ar.assertion_id),
                            kind=gap_kind,
                            dimension=CoverageDimension.ATOMIC_CLAIM,
                            requirement_id=req.requirement_id,
                            claim_ref=claim_ref,
                            description=(
                                f"Assertion '{ar.assertion_id}' lacked sufficient runtime evidence "
                                f"({gap_kind.value})."
                            ),
                            evidence_layer=EvidenceLayer.RUNTIME_OBSERVED,
                        )
                    )
                elif seq_id and seq_id in aborted_seq_ids:
                    claim_insufficient = True
                    any_redacted_or_insufficient = True
                elif ar.verdict is OracleVerdictKind.PASS:
                    claim_has_pass = True

                oracle_ast = assertions_by_id.get(ar.assertion_id)
                persisted_meta = persisted_meta_by_id.get(ar.assertion_id)
                if oracle_ast is not None:
                    asm = classify_assertion_strength(
                        oracle_ast,
                        is_negative_case=(ar.assertion_id in negative_assertion_ids),
                        claim_kind=ck_map.get(claim_ref),
                    )
                    strengths.append(asm.strength)
                    if asm.strength is AssertionStrength.WEAK:
                        weak_n += 1
                    elif asm.strength is AssertionStrength.MODERATE:
                        mod_n += 1
                    else:
                        strong_n += 1
                elif persisted_meta is not None:
                    p_strength = persisted_meta.strength
                    strengths.append(p_strength)
                    if p_strength is AssertionStrength.WEAK:
                        weak_n += 1
                    elif p_strength is AssertionStrength.MODERATE:
                        mod_n += 1
                    else:
                        strong_n += 1
                else:
                    # Without OracleAssertion definition or sidecar, strength cannot be inferred
                    reasons.append(f"Assertion '{ar.assertion_id}' definition unavailable; strength unknown.")

            strongest = (
                max(strengths, key=lambda s: _STRENGTH_RANK[s]) if strengths else None
            )
            ck_norm = (ck_map.get(claim_ref) or "").strip().lower()
            requires_non_weak = (
                (ck_norm == "mutation" and active_thresholds.require_non_weak_for_mutations)
                or (ck_norm == "value" and active_thresholds.require_non_weak_for_values)
            )
            if requires_non_weak and strongest is AssertionStrength.WEAK:
                weak_for_typed_claim = True
                req_gaps.append(
                    CoverageGap(
                        gap_id=compute_coverage_id("gap", "weak", req.requirement_id, claim_ref),
                        kind=CoverageGapKind.WEAK_ASSERTION_ONLY,
                        dimension=CoverageDimension.ATOMIC_CLAIM,
                        requirement_id=req.requirement_id,
                        claim_ref=claim_ref,
                        description=f"Claim '{claim_ref}' ({ck_norm}) is backed only by WEAK assertion(s).",
                        evidence_layer=EvidenceLayer.RUNTIME_OBSERVED,
                    )
                )

            if claim_has_pass and not claim_insufficient and not (requires_non_weak and strongest is AssertionStrength.WEAK):
                c_status = CoverageStatus.COVERED
            elif claim_insufficient:
                c_status = CoverageStatus.PARTIAL
                all_claims_covered = False
            else:
                c_status = CoverageStatus.PARTIAL
                all_claims_covered = False

            claim_entries.append(
                ClaimCoverageEntry(
                    requirement_id=req.requirement_id,
                    claim_ref=claim_ref,
                    status=c_status,
                    strongest_assertion=strongest,
                    evidence_layer=EvidenceLayer.RUNTIME_OBSERVED,
                    assertion_ids=tuple(a_ids),
                    evidence_refs=tuple(refs[: active_limits.max_evidence_refs]),
                    reasons=tuple(reasons),
                )
            )

        if any_runtime:
            runtime_covered_req_ids.add(req.requirement_id)

        if not any_runtime:
            sufficiency = EvidenceSufficiency.UNEXERCISED
            note = "Zero runtime observations linked to this requirement."
        elif all_claims_covered and not any_redacted_or_insufficient and not weak_for_typed_claim:
            sufficiency = EvidenceSufficiency.SUFFICIENT
            note = "All authoritative claims exercised with passing non-redacted runtime evidence."
        elif any_redacted_or_insufficient and not any(
            c.status is CoverageStatus.COVERED for c in claim_entries
        ):
            sufficiency = EvidenceSufficiency.INSUFFICIENT
            note = "Runtime execution occurred, but evidence was redacted, aborted, or insufficient."
        else:
            sufficiency = EvidenceSufficiency.PARTIAL
            if m4_verdict == OracleVerdictKind.PASS.value:
                note = (
                    "M4 PASS reflects mapped assertions only; M18 PARTIAL indicates unexercised "
                    "or weak claim coverage."
                )
            else:
                note = "Requirement has partial runtime evidence; gaps remain."

        req_reports.append(
            RequirementCoverageReport(
                requirement_id=req.requirement_id,
                m4_verdict=m4_verdict,
                m4_implementation_status=m4_impl,
                evidence_sufficiency=sufficiency,
                weak_assertion_count=weak_n,
                moderate_assertion_count=mod_n,
                strong_assertion_count=strong_n,
                claims=tuple(claim_entries),
                gaps=tuple(sorted(req_gaps, key=lambda g: g.gap_id)),
                advisory_note=note,
            )
        )
        all_gaps.extend(req_gaps)

    req_id_set = {r.requirement_id for r in spec.requirements}
    all_gaps.extend(
        _extract_static_unexercised_gaps(static_evidence_report, req_id_set, runtime_covered_req_ids)
    )
    all_gaps.extend(_extract_unexecuted_scenario_gaps(planned_scenarios, executed_seq_ids))

    sorted_gaps = tuple(sorted(all_gaps, key=lambda g: g.gap_id))
    if len(sorted_gaps) > active_limits.max_gaps:
        sorted_gaps = sorted_gaps[: active_limits.max_gaps]
        truncated = True

    cov_id = compute_coverage_id("cov", spec.spec_id, report.report_id, report.run_id or "none")
    return CoverageMatrix(
        coverage_id=cov_id,
        schema_version=COVERAGE_SCHEMA_VERSION,
        spec_id=spec.spec_id,
        run_id=report.run_id,
        requirements=tuple(req_reports),
        gaps=sorted_gaps,
        redundancies=(),
        truncated=truncated,
        warnings=tuple(warnings),
        advisory_only=True,
    )
