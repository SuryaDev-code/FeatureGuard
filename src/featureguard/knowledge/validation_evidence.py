"""Evidence recording, provenance, and deterministic deduplication (M17.3).

Independence invariant:
    Three captures of the same underlying run (e.g., via M2, M4, and M11) share
    the same ``independence_key`` derived from ``(project_id, underlying_event_id)``
    and therefore count as ONE independent observation — never three.
    Timestamps are never used to infer independence.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import hashlib

from featureguard.knowledge.models import KnowledgeItem, MemoryScope
from featureguard.knowledge.sanitizer import validate_shared_text
from featureguard.knowledge.validation_models import (
    VALIDATION_SCHEMA_VERSION,
    ApplicabilityContext,
    ValidationEvidenceSourceKind,
    ValidationObservation,
    ValidationOutcome,
    compute_independence_key,
    compute_project_origin_hash,
)
from featureguard.knowledge.validation_storage import ValidationOverlayStore


class DuplicateClassification(StrEnum):
    """Deterministic classification of a newly recorded observation."""

    NEW_INDEPENDENT = "new_independent"
    EXACT_DUPLICATE = "exact_duplicate"
    REPEATED_OBSERVATION = "repeated_observation"


@dataclass(frozen=True)
class RecordingResult:
    """Outcome of recording a validation observation."""

    observation: ValidationObservation
    classification: DuplicateClassification
    counts_as_independent: bool
    existing_observation_id: str | None = None


@dataclass(frozen=True)
class IndependenceSummary:
    """Deduplicated counts grouped by ``(knowledge_id, independence_key)``."""

    independent_supporting_keys: frozenset[str]
    independent_contradicting_keys: frozenset[str]
    independent_inconclusive_keys: frozenset[str]
    distinct_project_origins: frozenset[str]
    total_raw_observations: int

    @property
    def independent_supporting_count(self) -> int:
        return len(self.independent_supporting_keys)

    @property
    def independent_contradicting_count(self) -> int:
        return len(self.independent_contradicting_keys)

    @property
    def distinct_project_count(self) -> int:
        return len(self.distinct_project_origins)


def _short_sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _require_non_empty(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string (missing identifiers are rejected).")
    return value.strip()


def record_validation_observation(
    *,
    item: KnowledgeItem,
    store: ValidationOverlayStore,
    project_id: str,
    underlying_event_id: str,
    source_kind: ValidationEvidenceSourceKind,
    source_id: str,
    source_sha256: str,
    outcome: ValidationOutcome,
    context: ApplicabilityContext,
    summary: str,
    scope: MemoryScope | None = None,
    observed_at: str | None = None,
    forbidden_shared_terms: Sequence[str] = (),
) -> RecordingResult:
    """Validate, fingerprint, deduplicate, and record a compact historical observation.

    Never copies raw traces or source code; never overwrites existing records.
    """
    eff_project = _require_non_empty("project_id", project_id)
    eff_event = _require_non_empty("underlying_event_id", underlying_event_id)
    eff_source_id = _require_non_empty("source_id", source_id)
    eff_source_sha = _require_non_empty("source_sha256", source_sha256)
    eff_summary = _require_non_empty("summary", summary)
    eff_scope = scope or item.scope

    if eff_scope is MemoryScope.SHARED_GLOBAL:
        terms = list(forbidden_shared_terms)
        terms.append(eff_project)
        validate_shared_text(
            eff_summary,
            field_name="summary",
            forbidden_terms=terms,
        )

    ind_key = compute_independence_key(eff_project, eff_event)
    origin_hash = compute_project_origin_hash(eff_project)
    obs_id = f"obs-{_short_sha(f'{item.knowledge_id}:{source_kind.value}:{eff_source_id}:{eff_source_sha}:{outcome.value}')}"

    canonical = {
        "schema_version": VALIDATION_SCHEMA_VERSION,
        "observation_id": obs_id,
        "knowledge_id": item.knowledge_id,
        "knowledge_content_sha256": item.content_sha256,
        "source_kind": source_kind.value,
        "source_id": eff_source_id,
        "source_sha256": eff_source_sha,
        "independence_key": ind_key,
        "project_origin_hash": origin_hash,
        "scope": eff_scope.value,
        "outcome": outcome.value,
        "context": context.to_dict(),
        "summary": eff_summary,
    }
    obs_sha = ValidationObservation.compute_sha256(canonical)
    obs = ValidationObservation(
        observation_id=obs_id,
        schema_version=VALIDATION_SCHEMA_VERSION,
        knowledge_id=item.knowledge_id,
        knowledge_content_sha256=item.content_sha256,
        source_kind=source_kind,
        source_id=eff_source_id,
        source_sha256=eff_source_sha,
        independence_key=ind_key,
        project_origin_hash=origin_hash,
        scope=eff_scope,
        outcome=outcome,
        context=context,
        summary=eff_summary,
        observed_at=observed_at or _utc_now(),
        observation_sha256=obs_sha,
    )

    existing = store.list_observations(item.knowledge_id)
    for prev in existing:
        if prev.observation_sha256 == obs.observation_sha256:
            return RecordingResult(
                observation=prev,
                classification=DuplicateClassification.EXACT_DUPLICATE,
                counts_as_independent=False,
                existing_observation_id=prev.observation_id,
            )

    same_event = next((prev for prev in existing if prev.independence_key == ind_key), None)
    store.save_observation(obs, overwrite=False)
    if same_event is not None:
        return RecordingResult(
            observation=obs,
            classification=DuplicateClassification.REPEATED_OBSERVATION,
            counts_as_independent=False,
            existing_observation_id=same_event.observation_id,
        )
    return RecordingResult(
        observation=obs,
        classification=DuplicateClassification.NEW_INDEPENDENT,
        counts_as_independent=True,
        existing_observation_id=None,
    )


def summarize_independent_observations(
    observations: Sequence[ValidationObservation],
) -> IndependenceSummary:
    """Compute deduplicated independent observation counts across raw entries.

    Observations sharing ``(knowledge_id, independence_key)`` OR copying the
    exact same ``(knowledge_id, outcome, source_sha256)`` across projects count
    as ONE independent observation so copied evidence cannot inflate support or
    project diversity.
    """
    sup: set[str] = set()
    con: set[str] = set()
    inc: set[str] = set()
    origins: set[str] = set()
    seen_source_sha: dict[tuple[str, ValidationOutcome, str], str] = {}
    for obs in sorted(observations, key=lambda o: (o.observed_at, o.observation_id)):
        ind_token = f"{obs.knowledge_id}:{obs.independence_key}"
        sha_key = (obs.knowledge_id, obs.outcome, obs.source_sha256)
        if sha_key in seen_source_sha:
            # Copied artifact across projects: reuse canonical key, do not add project origin
            key = seen_source_sha[sha_key]
        else:
            seen_source_sha[sha_key] = ind_token
            key = ind_token
            origins.add(obs.project_origin_hash)
        if obs.outcome is ValidationOutcome.SUPPORTS:
            sup.add(key)
        elif obs.outcome is ValidationOutcome.CONTRADICTS:
            con.add(key)
        else:
            inc.add(key)
    return IndependenceSummary(
        independent_supporting_keys=frozenset(sup),
        independent_contradicting_keys=frozenset(con),
        independent_inconclusive_keys=frozenset(inc),
        distinct_project_origins=frozenset(origins),
        total_raw_observations=len(observations),
    )
