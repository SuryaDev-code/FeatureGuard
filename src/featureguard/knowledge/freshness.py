"""Deterministic freshness and applicability evaluation engine (M17.6).

Design invariants:
    - Age alone NEVER marks knowledge STALE or INVALID.
    - Unknown compatibility is distinct from confirmed incompatibility.
    - Strictly read-only: returns explanations and recommendations only,
      never mutating M16 KnowledgeItem lifecycle or confidence fields.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import hashlib
import json
import re

from featureguard.knowledge.models import KnowledgeItem
from featureguard.knowledge.validation_models import (
    ApplicabilityContext,
    ContradictionKind,
    ContradictionRecord,
    ValidationObservation,
    ValidationOutcome,
)

_CMP_RE = re.compile(r"^(>=|<=|>|<|==|!=)\s*([0-9]+(?:\.[0-9]+)*)$")


class ApplicabilityStatus(StrEnum):
    """Compatibility of historical knowledge with the current project context."""

    APPLICABLE = "applicable"
    POSSIBLY_APPLICABLE = "possibly_applicable"
    INCOMPATIBLE = "incompatible"
    UNKNOWN = "unknown"


class FreshnessStatus(StrEnum):
    """Freshness classification (age alone never produces STALE)."""

    FRESH = "fresh"
    REVALIDATION_SUGGESTED = "revalidation_suggested"
    STALE = "stale"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class FreshnessThresholds:
    """Configurable thresholds for advisory revalidation reminders."""

    max_age_days_before_revalidation: int = 180

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_age_days_before_revalidation, bool)
            or not isinstance(self.max_age_days_before_revalidation, int)
            or self.max_age_days_before_revalidation <= 0
        ):
            raise ValueError("max_age_days_before_revalidation must be a positive integer.")


@dataclass(frozen=True)
class CurrentEnvironmentContext:
    """Sanitized, secret-free description of the current project environment."""

    framework: str | None = None
    framework_version: str | None = None
    python_minor: str | None = None
    api_behavior_tag: str | None = None
    config_tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "framework": self.framework,
            "framework_version": self.framework_version,
            "python_minor": self.python_minor,
            "api_behavior_tag": self.api_behavior_tag,
            "config_tags": sorted(t.strip().lower() for t in self.config_tags if t.strip()),
        }


@dataclass(frozen=True)
class FreshnessApplicabilityResult:
    """Explainable, deterministic result of freshness and applicability evaluation."""

    knowledge_id: str
    current_context_fingerprint: str
    historical_context_fingerprint: str
    applicability_status: ApplicabilityStatus
    freshness_status: FreshnessStatus
    matched_fields: tuple[str, ...]
    mismatched_fields: tuple[str, ...]
    unknown_fields: tuple[str, ...]
    supporting_observation_ids: tuple[str, ...]
    contradiction_ids: tuple[str, ...]
    revalidation_recommended: bool
    explanation: tuple[str, ...]
    limitations: tuple[str, ...]


def _fp(payload: dict[str, object]) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _parse_ver_tuple(text: str) -> tuple[int, ...] | None:
    cleaned = text.strip()
    if not re.match(r"^[0-9]+(?:\.[0-9]+)*$", cleaned):
        return None
    parts = [int(p) for p in cleaned.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def _version_in_range(version: str, spec: str) -> bool | None:
    """Evaluate simple comma-separated version constraints without external deps.

    Returns ``None`` when syntax cannot be evaluated deterministically.
    """
    ver = _parse_ver_tuple(version)
    if ver is None:
        return None
    for clause in spec.split(","):
        m = _CMP_RE.match(clause.strip())
        if not m:
            return None
        op, rhs_raw = m.group(1), m.group(2)
        rhs = _parse_ver_tuple(rhs_raw)
        if rhs is None:
            return None
        if op == ">=" and not (ver >= rhs):
            return False
        if op == "<=" and not (ver <= rhs):
            return False
        if op == ">" and not (ver > rhs):
            return False
        if op == "<" and not (ver < rhs):
            return False
        if op == "==" and not (ver == rhs):
            return False
        if op == "!=" and not (ver != rhs):
            return False
    return True


def _parse_dt(raw: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def evaluate_freshness_and_applicability(
    item: KnowledgeItem,
    historical_context: ApplicabilityContext,
    current_context: CurrentEnvironmentContext,
    *,
    observations: Sequence[ValidationObservation] = (),
    contradictions: Sequence[ContradictionRecord] = (),
    superseded_by_id: str | None = None,
    now: datetime | None = None,
    thresholds: FreshnessThresholds | None = None,
) -> FreshnessApplicabilityResult:
    """Evaluate applicability and freshness deterministically (read-only)."""
    active_thresholds = thresholds or FreshnessThresholds()
    matched: list[str] = []
    mismatched: list[str] = []
    unknown: list[str] = []
    explanation: list[str] = []

    hard_incompatible = False
    soft_drift = False

    # Framework identity
    if current_context.framework is None or not current_context.framework.strip():
        unknown.append("framework")
    elif current_context.framework.strip().lower() == historical_context.framework.strip().lower():
        matched.append("framework")
    else:
        mismatched.append("framework")
        hard_incompatible = True
        explanation.append(
            f"Framework mismatch: historical '{historical_context.framework}' vs current '{current_context.framework}'."
        )

    # Framework version compatibility
    if not historical_context.framework_version_range or not current_context.framework_version:
        unknown.append("framework_version")
    else:
        compat = _version_in_range(
            current_context.framework_version,
            historical_context.framework_version_range,
        )
        if compat is True:
            matched.append("framework_version")
        elif compat is False:
            mismatched.append("framework_version")
            hard_incompatible = True
            explanation.append(
                f"Framework version '{current_context.framework_version}' is outside range '{historical_context.framework_version_range}'."
            )
        else:
            unknown.append("framework_version")

    # Python minor version (soft drift, not hard incompatibility)
    if not historical_context.python_minor or not current_context.python_minor:
        unknown.append("python_minor")
    elif historical_context.python_minor.strip() == current_context.python_minor.strip():
        matched.append("python_minor")
    else:
        mismatched.append("python_minor")
        soft_drift = True
        explanation.append(
            f"Python minor version changed ({historical_context.python_minor} -> {current_context.python_minor}); revalidation suggested."
        )

    # Configuration tags (soft drift)
    hist_cfg = frozenset(t.strip().lower() for t in historical_context.config_tags if t.strip())
    cur_cfg = frozenset(t.strip().lower() for t in current_context.config_tags if t.strip())
    if hist_cfg or cur_cfg:
        if hist_cfg == cur_cfg:
            matched.append("config_tags")
        else:
            mismatched.append("config_tags")
            soft_drift = True
            explanation.append(
                f"Configuration tags changed ({sorted(hist_cfg)} -> {sorted(cur_cfg)})."
            )

    # API behaviour tag
    if historical_context.api_behavior_tag and current_context.api_behavior_tag:
        if historical_context.api_behavior_tag.strip().lower() == current_context.api_behavior_tag.strip().lower():
            matched.append("api_behavior_tag")
        else:
            mismatched.append("api_behavior_tag")
            soft_drift = True
            explanation.append("API behaviour context tag differs from historical observation.")

    # Derive ApplicabilityStatus
    if hard_incompatible:
        app_status = ApplicabilityStatus.INCOMPATIBLE
    elif soft_drift:
        app_status = ApplicabilityStatus.POSSIBLY_APPLICABLE
    elif "framework" in matched:
        app_status = ApplicabilityStatus.APPLICABLE
    else:
        app_status = ApplicabilityStatus.UNKNOWN

    # Observation ages & contradictions
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    sup_obs = sorted(
        (o for o in observations if o.knowledge_id == item.knowledge_id and o.outcome is ValidationOutcome.SUPPORTS),
        key=lambda o: o.observation_id,
    )
    sup_ids = tuple(o.observation_id for o in sup_obs)
    latest_dt: datetime | None = None
    for o in sup_obs:
        dt = _parse_dt(o.observed_at)
        if dt is not None and (latest_dt is None or dt > latest_dt):
            latest_dt = dt

    aged = False
    if latest_dt is not None:
        age_days = (ref_now - latest_dt).days
        if age_days > active_thresholds.max_age_days_before_revalidation:
            aged = True
            explanation.append(
                f"Latest supporting observation is {age_days} days old (> {active_thresholds.max_age_days_before_revalidation}); revalidation suggested, not automatically invalid."
            )

    unresolved_genuine = tuple(
        sorted(
            c.contradiction_id
            for c in contradictions
            if c.knowledge_id == item.knowledge_id
            and not c.resolved
            and c.kind is ContradictionKind.GENUINE_CONTRADICTION
        )
    )
    all_ctr_ids = tuple(
        sorted(c.contradiction_id for c in contradictions if c.knowledge_id == item.knowledge_id)
    )

    if superseded_by_id:
        explanation.append(f"Superseded by newer knowledge item '{superseded_by_id}'.")
    if unresolved_genuine:
        explanation.append(f"Unresolved genuine contradiction(s): {', '.join(unresolved_genuine)}.")

    # Derive FreshnessStatus (age alone NEVER produces STALE)
    if hard_incompatible or superseded_by_id or unresolved_genuine:
        fresh_status = FreshnessStatus.STALE
        reval = True
    elif aged or soft_drift:
        fresh_status = FreshnessStatus.REVALIDATION_SUGGESTED
        reval = True
    elif sup_obs:
        fresh_status = FreshnessStatus.FRESH
        reval = False
    else:
        fresh_status = FreshnessStatus.UNKNOWN
        reval = False

    if not explanation:
        explanation.append("Historical and current contexts align with no detected drift.")

    limitations = (
        "Freshness and applicability evaluation is strictly advisory and read-only.",
        "Age alone never invalidates knowledge or marks it STALE.",
        "M4 remains the sole deterministic verification verdict authority.",
    )
    return FreshnessApplicabilityResult(
        knowledge_id=item.knowledge_id,
        current_context_fingerprint=_fp(current_context.to_dict()),
        historical_context_fingerprint=_fp(historical_context.to_dict()),
        applicability_status=app_status,
        freshness_status=fresh_status,
        matched_fields=tuple(matched),
        mismatched_fields=tuple(mismatched),
        unknown_fields=tuple(unknown),
        supporting_observation_ids=sup_ids,
        contradiction_ids=all_ctr_ids,
        revalidation_recommended=reval,
        explanation=tuple(explanation),
        limitations=limitations,
    )
