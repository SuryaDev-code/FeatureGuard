"""Deterministic, explainable confidence calibration engine (M17.4).

Calibrates empirical reliability of historical engineering knowledge into
discrete M16 ``KnowledgeConfidence`` tiers (LOW / MEDIUM / HIGH) with a full
bounded integer score breakdown (0..100).

Authority invariant:
    Calibration never overwrites M16 ``KnowledgeItem.confidence``, never alters
    M4 verdicts, and never treats static analysis as runtime proof.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib

from featureguard.knowledge.models import KnowledgeConfidence, KnowledgeItem
from featureguard.knowledge.validation_evidence import summarize_independent_observations
from featureguard.knowledge.validation_models import (
    VALIDATION_SCHEMA_VERSION,
    ConfidenceBreakdown,
    ContradictionKind,
    ContradictionRecord,
    ReliabilityState,
    ValidationAssessment,
    ValidationEvidenceSourceKind,
    ValidationObservation,
    ValidationOutcome,
)

_RUNTIME_SOURCES = frozenset(
    {
        ValidationEvidenceSourceKind.M4_RESULT,
        ValidationEvidenceSourceKind.M2_OBSERVATION,
        ValidationEvidenceSourceKind.INDEPENDENT_PROJECT,
    }
)

_SOURCE_QUALITY_TIER: dict[ValidationEvidenceSourceKind, int] = {
    ValidationEvidenceSourceKind.M4_RESULT: 2,
    ValidationEvidenceSourceKind.INDEPENDENT_PROJECT: 2,
    ValidationEvidenceSourceKind.M2_OBSERVATION: 2,
    ValidationEvidenceSourceKind.M11_DIAGNOSTIC: 1,
    ValidationEvidenceSourceKind.M10_STATIC: 1,
    ValidationEvidenceSourceKind.HUMAN_VALIDATION: 1,
}


@dataclass(frozen=True)
class ConfidenceCalibrationResult:
    """Explainable result of deterministic confidence calibration."""

    breakdown: ConfidenceBreakdown
    score: int
    reliability_state: ReliabilityState
    support_points: int
    diversity_points: int
    quality_points: int
    human_points: int
    contradiction_penalty: int
    compatibility_penalty: int
    freshness_penalty: int
    explanation: tuple[str, ...]
    limitations: tuple[str, ...]


def calibrate_confidence(
    observations: Sequence[ValidationObservation],
    *,
    contradictions: Sequence[ContradictionRecord] = (),
    human_validated: bool = False,
    is_stale: bool = False,
    is_incompatible: bool = False,
    revalidation_suggested: bool = False,
) -> ConfidenceCalibrationResult:
    """Deterministically calibrate confidence from deduplicated observations."""
    summary = summarize_independent_observations(observations)
    sup_count = summary.independent_supporting_count
    con_count = summary.independent_contradicting_count
    distinct_origins = summary.distinct_project_count

    has_human_obs = any(
        o.source_kind is ValidationEvidenceSourceKind.HUMAN_VALIDATION
        and o.outcome is ValidationOutcome.SUPPORTS
        for o in observations
    )
    eff_human = bool(human_validated or has_human_obs)

    has_runtime_support = any(
        o.source_kind in _RUNTIME_SOURCES and o.outcome is ValidationOutcome.SUPPORTS
        for o in observations
    )
    evidence_tier_score = max(
        (
            _SOURCE_QUALITY_TIER.get(o.source_kind, 0)
            for o in observations
            if o.outcome is ValidationOutcome.SUPPORTS
        ),
        default=0,
    )

    unresolved_genuine = sum(
        1
        for c in contradictions
        if not c.resolved and c.kind is ContradictionKind.GENUINE_CONTRADICTION
    )
    is_disputed = con_count > 0 or unresolved_genuine > 0

    support_points = min(40, sup_count * 20)
    diversity_points = 20 if distinct_origins >= 2 else 0
    quality_points = 15 if has_runtime_support else 0
    human_points = 20 if eff_human else 0
    contradiction_penalty = (con_count * 35) + (unresolved_genuine * 25)
    compatibility_penalty = 20 if is_incompatible else 0
    freshness_penalty = 5 if revalidation_suggested else 0

    raw_score = (
        support_points
        + diversity_points
        + quality_points
        + human_points
        - contradiction_penalty
        - compatibility_penalty
        - freshness_penalty
    )
    score = max(0, min(100, raw_score))

    reasons: list[str] = []
    if sup_count == 0:
        reasons.append("No independent supporting observations recorded.")
    elif sup_count == 1:
        reasons.append(
            f"Single independent supporting observation ({summary.total_raw_observations} raw capture(s) deduplicated)."
        )
    else:
        reasons.append(
            f"{sup_count} independent supporting observations across {distinct_origins} distinct project origin(s)."
        )
    if has_runtime_support:
        reasons.append("Includes runtime verification supporting evidence (+15).")
    elif sup_count > 0:
        reasons.append("Static/diagnostic evidence only; runtime evidence bonus not applied (+0).")
    if eff_human:
        reasons.append("Includes explicit human validation (+20).")
    if is_disputed:
        reasons.append(
            f"Disputed: {con_count} independent contradicting observation(s), {unresolved_genuine} unresolved genuine contradiction(s)."
        )
    if is_incompatible:
        reasons.append("Confirmed technology/version incompatibility (-20).")
    if is_stale:
        reasons.append("Marked stale due to applicability/version drift; capped at LOW.")
    elif revalidation_suggested:
        reasons.append("Revalidation suggested due to age/interval (-5); not automatically invalid.")

    # Discrete tier decision with strict safety gates
    if is_disputed or is_stale or is_incompatible:
        confidence = KnowledgeConfidence.LOW
    elif (
        score >= 75
        and has_runtime_support
        and eff_human
        and (distinct_origins >= 2 or sup_count >= 2)
    ):
        confidence = KnowledgeConfidence.HIGH
    elif score >= 40 and (sup_count >= 2 or (sup_count >= 1 and eff_human)):
        confidence = KnowledgeConfidence.MEDIUM
    else:
        confidence = KnowledgeConfidence.LOW

    # Derived reliability state
    if is_disputed:
        rel_state = ReliabilityState.DISPUTED
    elif is_stale:
        rel_state = ReliabilityState.STALE
    elif confidence in {KnowledgeConfidence.MEDIUM, KnowledgeConfidence.HIGH}:
        rel_state = ReliabilityState.VALIDATED
    elif summary.total_raw_observations == 0:
        rel_state = ReliabilityState.UNVALIDATED
    else:
        rel_state = ReliabilityState.OBSERVED

    breakdown = ConfidenceBreakdown(
        calibrated_confidence=confidence,
        independent_supporting_runs=sup_count,
        distinct_project_origins=distinct_origins,
        independent_contradicting_runs=con_count,
        evidence_tier_score=evidence_tier_score,
        has_human_validation=eff_human,
        is_stale=is_stale,
        is_disputed=is_disputed,
        reasons=tuple(reasons),
    )
    limitations = (
        "Historical knowledge confidence never establishes current candidate behaviour.",
        "M4 remains the sole deterministic verification verdict authority.",
        "Human validation reflects audit metadata, not cryptographic authentication.",
    )
    return ConfidenceCalibrationResult(
        breakdown=breakdown,
        score=score,
        reliability_state=rel_state,
        support_points=support_points,
        diversity_points=diversity_points,
        quality_points=quality_points,
        human_points=human_points,
        contradiction_penalty=contradiction_penalty,
        compatibility_penalty=compatibility_penalty,
        freshness_penalty=freshness_penalty,
        explanation=tuple(reasons),
        limitations=limitations,
    )


def build_validation_assessment(
    item: KnowledgeItem,
    observations: Sequence[ValidationObservation],
    *,
    contradictions: Sequence[ContradictionRecord] = (),
    human_validated: bool = False,
    is_stale: bool = False,
    is_incompatible: bool = False,
    revalidation_suggested: bool = False,
    freshness_reasons: tuple[str, ...] = (),
    assessed_at: str | None = None,
) -> ValidationAssessment:
    """Create a deterministic, immutable ``ValidationAssessment`` overlay snapshot."""
    result = calibrate_confidence(
        observations,
        contradictions=contradictions,
        human_validated=human_validated,
        is_stale=is_stale,
        is_incompatible=is_incompatible,
        revalidation_suggested=revalidation_suggested,
    )
    obs_sig = ",".join(sorted(o.observation_sha256 for o in observations))
    ctr_sig = ",".join(sorted(c.contradiction_id for c in contradictions))
    aid_hash = hashlib.sha256(
        f"{item.knowledge_id}:{item.content_sha256}:{obs_sig}:{ctr_sig}:{result.score}:{result.reliability_state.value}".encode(
            "utf-8"
        )
    ).hexdigest()[:12]
    return ValidationAssessment(
        assessment_id=f"va-{aid_hash}",
        schema_version=VALIDATION_SCHEMA_VERSION,
        knowledge_id=item.knowledge_id,
        knowledge_content_sha256=item.content_sha256,
        reliability_state=result.reliability_state,
        confidence_breakdown=result.breakdown,
        revalidation_suggested=revalidation_suggested,
        freshness_reasons=freshness_reasons,
        assessed_at=assessed_at or datetime.now(timezone.utc).isoformat(),
    )
