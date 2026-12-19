"""Deterministic coverage-gap detection, scenario redundancy, and advisory planning (M18.6).

Hard invariants:
    - Zero AI scoring; all prioritization is deterministic and explainable.
    - Historical knowledge (M16/M17) ALWAYS carries ``hypothesis_only=True`` and
      never counts as current runtime coverage or alters M4 verdicts.
    - Never executes candidate code or scenarios automatically.
    - Different expected values, execution order, or transitions are never
      collapsed as duplicates.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from featureguard.coverage.config import CoverageLimits
from featureguard.coverage.models import (
    CoverageDimension,
    CoverageGap,
    CoverageGapKind,
    CoverageMatrix,
    CoverageStatus,
    EvidenceLayer,
    ScenarioRedundancyFinding,
    compute_coverage_id,
)


class GapCertainty(StrEnum):
    """Distinguishes confirmed gaps from potential or metadata-limited gaps."""

    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ClassifiedCoverageGap:
    """A CoverageGap annotated with certainty and any missing metadata reason."""

    gap: CoverageGap
    certainty: GapCertainty
    missing_metadata: str | None = None


@dataclass(frozen=True)
class ScenarioCoverageProfile:
    """Semantic footprint of one scenario for redundancy and marginal-gain analysis."""

    scenario_id: str
    claim_refs: frozenset[str] = frozenset()
    transition_ids: frozenset[str] = frozenset()
    negative_case_ids: frozenset[str] = frozenset()
    boundary_case_ids: frozenset[str] = frozenset()
    assertion_signatures: frozenset[str] = frozenset()
    step_order: tuple[str, ...] = ()
    cost: int = 1
    executed: bool = False


@dataclass(frozen=True)
class MarginalCoverageGain:
    """Incremental coverage contributed by one scenario over already-covered items."""

    scenario_id: str
    new_claims: int
    new_transitions: int
    new_negative_cases: int
    new_boundary_cases: int
    new_scenario_paths: int

    @property
    def total_gain(self) -> int:
        return (
            self.new_claims
            + self.new_transitions
            + self.new_negative_cases
            + self.new_boundary_cases
            + self.new_scenario_paths
        )


@dataclass(frozen=True)
class AdvisoryPlanningHint:
    """Historical M16/M17 suggestion for planning only (never runtime evidence)."""

    knowledge_id: str
    title: str
    recommended_checks: tuple[str, ...]
    reliability_state: str | None
    calibrated_confidence: str | None
    display_label: str
    hypothesis_only: bool = True


@dataclass(frozen=True)
class PrioritizedScenarioPlan:
    """Deterministic, bounded scenario plan with optional advisory knowledge hints."""

    ranked_scenarios: tuple[MarginalCoverageGain, ...]
    redundancies: tuple[ScenarioRedundancyFinding, ...]
    advisory_hints: tuple[AdvisoryPlanningHint, ...]
    warnings: tuple[str, ...] = ()
    truncated: bool = False
    advisory_only: bool = True


def identify_coverage_gaps(
    matrix: CoverageMatrix,
    *,
    required_negative_claims: frozenset[str] = frozenset(),
    required_boundary_claims: frozenset[str] = frozenset(),
    missing_metadata_notes: Sequence[str] = (),
    limits: CoverageLimits | None = None,
) -> tuple[ClassifiedCoverageGap, ...]:
    """Classify existing matrix gaps plus explicitly required negative/boundary gaps.

    Never invents negative or boundary requirements when not explicitly provided.
    """
    active_limits = limits or CoverageLimits()
    classified: list[ClassifiedCoverageGap] = []

    covered_claims: set[str] = set()
    for req in matrix.requirements:
        for claim in req.claims:
            if claim.status is CoverageStatus.COVERED:
                covered_claims.add(f"{req.requirement_id}:{claim.claim_ref}")
                covered_claims.add(claim.claim_ref)

    for gap in matrix.gaps:
        if gap.kind in {
            CoverageGapKind.UNEXERCISED_CLAIM,
            CoverageGapKind.WEAK_ASSERTION_ONLY,
            CoverageGapKind.REDACTED_EVIDENCE,
            CoverageGapKind.ABORTED_OR_INCOMPLETE_TRACE,
        }:
            certainty = GapCertainty.CONFIRMED
            missing = None
        elif gap.kind in {CoverageGapKind.STATIC_ONLY_PATH, CoverageGapKind.UNEXERCISED_TRANSITION}:
            certainty = GapCertainty.POTENTIAL
            missing = "No matching runtime ExecutionTrace linked to static/planned artifact."
        else:
            certainty = GapCertainty.UNKNOWN
            missing = "Insufficient metadata to classify gap certainty."
        classified.append(ClassifiedCoverageGap(gap=gap, certainty=certainty, missing_metadata=missing))

    for claim_key in sorted(required_negative_claims):
        if claim_key not in covered_claims:
            classified.append(
                ClassifiedCoverageGap(
                    gap=CoverageGap(
                        gap_id=compute_coverage_id("gap", "req_neg", claim_key),
                        kind=CoverageGapKind.MISSING_NEGATIVE_CASE,
                        dimension=CoverageDimension.NEGATIVE_CASE,
                        requirement_id=claim_key.split(":", 1)[0] if ":" in claim_key else None,
                        claim_ref=claim_key.split(":", 1)[1] if ":" in claim_key else claim_key,
                        description=f"Explicitly required negative case '{claim_key}' is unexercised.",
                        evidence_layer=EvidenceLayer.UNKNOWN,
                    ),
                    certainty=GapCertainty.CONFIRMED,
                )
            )

    for claim_key in sorted(required_boundary_claims):
        if claim_key not in covered_claims:
            classified.append(
                ClassifiedCoverageGap(
                    gap=CoverageGap(
                        gap_id=compute_coverage_id("gap", "req_bnd", claim_key),
                        kind=CoverageGapKind.MISSING_BOUNDARY_CASE,
                        dimension=CoverageDimension.BOUNDARY_CONDITION,
                        requirement_id=claim_key.split(":", 1)[0] if ":" in claim_key else None,
                        claim_ref=claim_key.split(":", 1)[1] if ":" in claim_key else claim_key,
                        description=f"Explicitly required boundary case '{claim_key}' is unexercised.",
                        evidence_layer=EvidenceLayer.UNKNOWN,
                    ),
                    certainty=GapCertainty.CONFIRMED,
                )
            )

    for note in missing_metadata_notes:
        if note.strip():
            classified.append(
                ClassifiedCoverageGap(
                    gap=CoverageGap(
                        gap_id=compute_coverage_id("gap", "meta", note.strip()),
                        kind=CoverageGapKind.UNEXERCISED_CLAIM,
                        dimension=CoverageDimension.ATOMIC_CLAIM,
                        requirement_id=None,
                        claim_ref=None,
                        description=note.strip(),
                        evidence_layer=EvidenceLayer.UNKNOWN,
                    ),
                    certainty=GapCertainty.UNKNOWN,
                    missing_metadata=note.strip(),
                )
            )

    classified.sort(key=lambda c: c.gap.gap_id)
    return tuple(classified[: active_limits.max_gaps])


def _footprint_key(s: ScenarioCoverageProfile) -> tuple[object, ...]:
    return (
        s.step_order,
        tuple(sorted(s.claim_refs)),
        tuple(sorted(s.transition_ids)),
        tuple(sorted(s.negative_case_ids)),
        tuple(sorted(s.boundary_case_ids)),
        tuple(sorted(s.assertion_signatures)),
    )


def _strictly_subsumed(sub: ScenarioCoverageProfile, sup: ScenarioCoverageProfile) -> bool:
    if sub.step_order != sup.step_order:
        return False
    return (
        sub.claim_refs <= sup.claim_refs
        and sub.transition_ids <= sup.transition_ids
        and sub.negative_case_ids <= sup.negative_case_ids
        and sub.boundary_case_ids <= sup.boundary_case_ids
        and sub.assertion_signatures <= sup.assertion_signatures
        and _footprint_key(sub) != _footprint_key(sup)
    )


def detect_redundant_scenarios(
    scenarios: Sequence[ScenarioCoverageProfile],
    *,
    limits: CoverageLimits | None = None,
) -> tuple[ScenarioRedundancyFinding, ...]:
    """Deterministically detect exact duplicate and strictly subsumed scenarios.

    Scenarios with different expected values (assertion signatures), execution
    order (``step_order``), or transitions are never treated as duplicates.
    """
    active_limits = limits or CoverageLimits()
    ordered = sorted(scenarios, key=lambda s: s.scenario_id)[: active_limits.max_scenarios]
    findings: list[ScenarioRedundancyFinding] = []
    seen_fp: dict[tuple[object, ...], str] = {}

    for scn in ordered:
        fp = _footprint_key(scn)
        if fp in seen_fp:
            findings.append(
                ScenarioRedundancyFinding(
                    scenario_id=scn.scenario_id,
                    marginal_gain=0,
                    subsumed_by_scenario_ids=(seen_fp[fp],),
                    reason=f"Exact duplicate of '{seen_fp[fp]}' (identical order, claims, transitions, and assertions).",
                )
            )
            continue
        seen_fp[fp] = scn.scenario_id

        supers = sorted(
            other.scenario_id for other in ordered if other.scenario_id != scn.scenario_id and _strictly_subsumed(scn, other)
        )
        if supers:
            findings.append(
                ScenarioRedundancyFinding(
                    scenario_id=scn.scenario_id,
                    marginal_gain=0,
                    subsumed_by_scenario_ids=tuple(supers),
                    reason=f"Strictly subsumed by {supers}; adds zero unique semantic coverage.",
                )
            )

    findings.sort(key=lambda f: f.scenario_id)
    return tuple(findings[: active_limits.max_redundancies])


def compute_marginal_coverage_gain(
    scenario: ScenarioCoverageProfile,
    *,
    already_covered_claims: frozenset[str] = frozenset(),
    already_covered_transitions: frozenset[str] = frozenset(),
    already_covered_negative: frozenset[str] = frozenset(),
    already_covered_boundary: frozenset[str] = frozenset(),
    already_executed_scenarios: frozenset[str] = frozenset(),
) -> MarginalCoverageGain:
    """Compute incremental coverage gain contributed by one scenario."""
    return MarginalCoverageGain(
        scenario_id=scenario.scenario_id,
        new_claims=len(scenario.claim_refs - already_covered_claims),
        new_transitions=len(scenario.transition_ids - already_covered_transitions),
        new_negative_cases=len(scenario.negative_case_ids - already_covered_negative),
        new_boundary_cases=len(scenario.boundary_case_ids - already_covered_boundary),
        new_scenario_paths=0 if scenario.scenario_id in already_executed_scenarios else 1,
    )


def prioritize_with_advisory_knowledge(
    scenarios: Sequence[ScenarioCoverageProfile],
    matrix: CoverageMatrix,
    *,
    project_store: object | None = None,
    expected_project_id: str | None = None,
    shared_store: object | None = None,
    project_overlay: object | None = None,
    shared_overlay: object | None = None,
    current_context: object | None = None,
    query_text: str = "",
    framework_tags: tuple[str, ...] = (),
    limits: CoverageLimits | None = None,
) -> PrioritizedScenarioPlan:
    """Deterministically prioritize scenarios and attach optional M16/M17 hints.

    Historical hints NEVER alter coverage counts or M4 verdicts.
    """
    active_limits = limits or CoverageLimits()
    ordered = sorted(scenarios, key=lambda s: s.scenario_id)
    truncated = len(ordered) > active_limits.max_scenarios
    bounded = ordered[: active_limits.max_scenarios]

    covered_claims: set[str] = set()
    for req in matrix.requirements:
        for claim in req.claims:
            if claim.status is CoverageStatus.COVERED:
                covered_claims.add(f"{req.requirement_id}:{claim.claim_ref}")
                covered_claims.add(claim.claim_ref)

    covered_transitions: set[str] = set()
    covered_negative: set[str] = set()
    covered_boundary: set[str] = set()
    executed_scns: set[str] = {s.scenario_id for s in bounded if s.executed}

    remaining = list(bounded)
    ranked: list[MarginalCoverageGain] = []
    redundancies = list(detect_redundant_scenarios(bounded, limits=active_limits))
    known_red_ids = {r.scenario_id for r in redundancies}

    while remaining:
        scored = [
            (
                compute_marginal_coverage_gain(
                    s,
                    already_covered_claims=frozenset(covered_claims),
                    already_covered_transitions=frozenset(covered_transitions),
                    already_covered_negative=frozenset(covered_negative),
                    already_covered_boundary=frozenset(covered_boundary),
                    already_executed_scenarios=frozenset(executed_scns),
                ),
                s,
            )
            for s in remaining
        ]
        scored.sort(
            key=lambda pair: (
                -pair[0].new_claims,
                -(pair[0].new_negative_cases + pair[0].new_boundary_cases),
                -pair[0].new_transitions,
                -pair[0].new_scenario_paths,
                pair[1].cost,
                pair[1].scenario_id,
            )
        )
        best_gain, best_scn = scored[0]
        ranked.append(best_gain)
        remaining.remove(best_scn)
        if best_gain.total_gain == 0 and best_scn.scenario_id not in known_red_ids:
            redundancies.append(
                ScenarioRedundancyFinding(
                    scenario_id=best_scn.scenario_id,
                    marginal_gain=0,
                    subsumed_by_scenario_ids=(),
                    reason="Adds zero marginal coverage relative to matrix and higher-ranked scenarios.",
                )
            )
            known_red_ids.add(best_scn.scenario_id)
        covered_claims.update(best_scn.claim_refs)
        covered_transitions.update(best_scn.transition_ids)
        covered_negative.update(best_scn.negative_case_ids)
        covered_boundary.update(best_scn.boundary_case_ids)
        executed_scns.add(best_scn.scenario_id)

    hints: list[AdvisoryPlanningHint] = []
    warnings: list[str] = []
    if project_store is not None or shared_store is not None:
        from featureguard.knowledge.retriever import RetrievalQuery, retrieve_with_validation

        vres = retrieve_with_validation(
            RetrievalQuery(text=query_text, framework_tags=framework_tags),
            project_store=project_store,  # type: ignore[arg-type]
            expected_project_id=expected_project_id,
            shared_store=shared_store,  # type: ignore[arg-type]
            project_overlay=project_overlay,
            shared_overlay=shared_overlay,
            current_context=current_context,
        )
        warnings.extend(vres.warnings)
        if project_store is not None and project_overlay is None:
            warnings.append("Project validation overlay unavailable; hints lack M17 reliability state.")
        if shared_store is not None and shared_overlay is None:
            warnings.append("Shared validation overlay unavailable; hints lack M17 reliability state.")
        for vh in (*vres.project_local, *vres.shared):
            hints.append(
                AdvisoryPlanningHint(
                    knowledge_id=vh.hit.item.knowledge_id,
                    title=vh.hit.item.title,
                    recommended_checks=vh.hit.item.recommended_checks,
                    reliability_state=vh.reliability_state,
                    calibrated_confidence=vh.calibrated_confidence,
                    display_label=vh.display_label,
                    hypothesis_only=True,
                )
            )

    return PrioritizedScenarioPlan(
        ranked_scenarios=tuple(ranked),
        redundancies=tuple(sorted(redundancies, key=lambda r: r.scenario_id)),
        advisory_hints=tuple(hints),
        warnings=tuple(warnings),
        truncated=truncated,
        advisory_only=True,
    )
