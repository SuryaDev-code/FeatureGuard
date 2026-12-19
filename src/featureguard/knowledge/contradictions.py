"""Deterministic contradiction detection and human resolution lifecycle (M17.5).

Rules:
    - Never silently merges, overwrites, or deletes conflicting knowledge.
    - Same ``independence_key`` never creates a contradiction.
    - Context, version, configuration, and insufficient-context differences are
      preserved distinctly and never falsely trigger genuine-contradiction penalties.
    - Human resolution/reopening appends immutable ``ValidationReviewDecision`` records.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
import hashlib

from featureguard.knowledge.validation_models import (
    VALIDATION_SCHEMA_VERSION,
    ContradictionKind,
    ContradictionRecord,
    ReliabilityState,
    ReviewActionKind,
    ValidationObservation,
    ValidationOutcome,
    ValidationReviewDecision,
)
from featureguard.knowledge.validation_storage import ValidationOverlayStore


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _short_sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _classify_pair(
    a: ValidationObservation,
    b: ValidationObservation,
) -> tuple[ContradictionKind, str] | None:
    """Deterministically classify whether two observations conflict and why."""
    if a.knowledge_id != b.knowledge_id:
        return None
    if a.independence_key == b.independence_key:
        return None

    outcomes = {a.outcome, b.outcome}
    if outcomes != {ValidationOutcome.SUPPORTS, ValidationOutcome.CONTRADICTS}:
        return None

    ctx_a = a.context
    ctx_b = b.context

    if ctx_a.framework.strip().lower() != ctx_b.framework.strip().lower():
        return (
            ContradictionKind.CONTEXT_DEPENDENT,
            f"Different frameworks ({ctx_a.framework} vs {ctx_b.framework}).",
        )

    tag_a = (ctx_a.api_behavior_tag or "").strip().lower()
    tag_b = (ctx_b.api_behavior_tag or "").strip().lower()
    if not tag_a and not tag_b:
        return (
            ContradictionKind.INSUFFICIENT_CONTEXT,
            "Both observations omit api_behavior_tag; cannot confirm genuine contradiction.",
        )
    if tag_a and tag_b and tag_a != tag_b:
        return (
            ContradictionKind.CONTEXT_DEPENDENT,
            f"Different API behaviour tags ({tag_a} vs {tag_b}).",
        )
    if bool(tag_a) != bool(tag_b):
        return (
            ContradictionKind.INSUFFICIENT_CONTEXT,
            "Only one observation provides api_behavior_tag; context is incomplete.",
        )

    ver_a = (ctx_a.framework_version_range or "").strip()
    ver_b = (ctx_b.framework_version_range or "").strip()
    if ver_a and ver_b and ver_a != ver_b:
        return (
            ContradictionKind.VERSION_DIFFERENCE,
            f"Different framework version ranges ({ver_a} vs {ver_b}).",
        )

    cfg_a = frozenset(t.strip().lower() for t in ctx_a.config_tags if t.strip())
    cfg_b = frozenset(t.strip().lower() for t in ctx_b.config_tags if t.strip())
    if cfg_a != cfg_b:
        return (
            ContradictionKind.CONFIGURATION_DIFFERENCE,
            f"Different configuration tags ({sorted(cfg_a)} vs {sorted(cfg_b)}).",
        )

    return (
        ContradictionKind.GENUINE_CONTRADICTION,
        f"Independent opposing observations for {ctx_a.framework}/{tag_a} under matching version and configuration.",
    )


def detect_contradictions(
    knowledge_id: str,
    observations: Sequence[ValidationObservation],
    *,
    recorded_at: str | None = None,
) -> tuple[ContradictionRecord, ...]:
    """Deterministically detect and deduplicate contradictions for ``knowledge_id``."""
    relevant = sorted(
        (o for o in observations if o.knowledge_id == knowledge_id),
        key=lambda o: o.observation_id,
    )
    ts = recorded_at or _utc_now()
    found: dict[str, ContradictionRecord] = {}

    for i in range(len(relevant)):
        for j in range(i + 1, len(relevant)):
            a, b = relevant[i], relevant[j]
            res = _classify_pair(a, b)
            if res is None:
                continue
            kind, explanation = res
            pair_a, pair_b = sorted((a.observation_id, b.observation_id))
            # Deduplicate by underlying independence_key pair so repeated captures of one run don't multiply records
            ind_pair = ":".join(sorted((a.independence_key, b.independence_key)))
            cid = f"ctr-{_short_sha(f'{knowledge_id}:{kind.value}:{ind_pair}')}"
            if cid in found:
                continue
            found[cid] = ContradictionRecord(
                contradiction_id=cid,
                schema_version=VALIDATION_SCHEMA_VERSION,
                knowledge_id=knowledge_id,
                kind=kind,
                observation_a_id=pair_a,
                observation_b_id=pair_b,
                explanation=explanation,
                resolved=False,
                resolution_note=None,
                recorded_at=ts,
            )

    return tuple(sorted(found.values(), key=lambda c: c.contradiction_id))


def resolve_contradiction(
    record: ContradictionRecord,
    *,
    knowledge_content_sha256: str,
    reviewer_id: str,
    resolution_note: str,
    store: ValidationOverlayStore,
    recorded_at: str | None = None,
) -> ContradictionRecord:
    """Explicitly resolve a contradiction and append an immutable review decision."""
    if not reviewer_id.strip():
        raise ValueError("reviewer_id must be non-empty.")
    if not resolution_note.strip():
        raise ValueError("resolution_note must be non-empty.")
    ts = recorded_at or _utc_now()
    resolved = ContradictionRecord(
        contradiction_id=record.contradiction_id,
        schema_version=VALIDATION_SCHEMA_VERSION,
        knowledge_id=record.knowledge_id,
        kind=record.kind,
        observation_a_id=record.observation_a_id,
        observation_b_id=record.observation_b_id,
        explanation=record.explanation,
        resolved=True,
        resolution_note=resolution_note.strip(),
        recorded_at=record.recorded_at,
    )
    store.save_contradiction(resolved, overwrite=True)
    store.save_review(
        ValidationReviewDecision(
            review_id=f"rev-{_short_sha(f'{record.contradiction_id}:resolve:{ts}:{reviewer_id}')}",
            schema_version=VALIDATION_SCHEMA_VERSION,
            knowledge_id=record.knowledge_id,
            knowledge_content_sha256=knowledge_content_sha256,
            action=ReviewActionKind.RESOLVE_CONTRADICTION,
            previous_state=ReliabilityState.DISPUTED,
            new_state=ReliabilityState.VALIDATED,
            reviewer_id=reviewer_id.strip(),
            reason=resolution_note.strip(),
            recorded_at=ts,
        )
    )
    return resolved


def reopen_contradiction(
    record: ContradictionRecord,
    *,
    knowledge_content_sha256: str,
    reviewer_id: str,
    reason: str,
    store: ValidationOverlayStore,
    recorded_at: str | None = None,
) -> ContradictionRecord:
    """Reopen a previously resolved contradiction while preserving audit history."""
    if not reviewer_id.strip():
        raise ValueError("reviewer_id must be non-empty.")
    if not reason.strip():
        raise ValueError("reason must be non-empty.")
    ts = recorded_at or _utc_now()
    reopened = ContradictionRecord(
        contradiction_id=record.contradiction_id,
        schema_version=VALIDATION_SCHEMA_VERSION,
        knowledge_id=record.knowledge_id,
        kind=record.kind,
        observation_a_id=record.observation_a_id,
        observation_b_id=record.observation_b_id,
        explanation=record.explanation,
        resolved=False,
        resolution_note=f"reopened: {reason.strip()}",
        recorded_at=record.recorded_at,
    )
    store.save_contradiction(reopened, overwrite=True)
    store.save_review(
        ValidationReviewDecision(
            review_id=f"rev-{_short_sha(f'{record.contradiction_id}:reopen:{ts}:{reviewer_id}')}",
            schema_version=VALIDATION_SCHEMA_VERSION,
            knowledge_id=record.knowledge_id,
            knowledge_content_sha256=knowledge_content_sha256,
            action=ReviewActionKind.RESOLVE_CONTRADICTION,
            previous_state=ReliabilityState.VALIDATED,
            new_state=ReliabilityState.DISPUTED,
            reviewer_id=reviewer_id.strip(),
            reason=f"reopened: {reason.strip()}",
            recorded_at=ts,
        )
    )
    return reopened
