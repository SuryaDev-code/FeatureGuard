"""Additive immutable overlay models for M17 Knowledge Validation & Confidence."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
import hashlib
import json
from typing import Any

from featureguard.knowledge.models import KnowledgeConfidence, MemoryScope

VALIDATION_SCHEMA_VERSION = "1.0"


class ReliabilityState(StrEnum):
    """Empirical reliability & freshness state (orthogonal to M16 lifecycle status)."""

    OBSERVED = "observed"
    UNVALIDATED = "unvalidated"
    VALIDATED = "validated"
    DISPUTED = "disputed"
    STALE = "stale"
    REJECTED = "rejected"


class ValidationEvidenceSourceKind(StrEnum):
    """Origin of a validation observation."""

    M2_OBSERVATION = "m2_observation"
    M4_RESULT = "m4_result"
    M11_DIAGNOSTIC = "m11_diagnostic"
    M10_STATIC = "m10_static"
    HUMAN_VALIDATION = "human_validation"
    INDEPENDENT_PROJECT = "independent_project"


class ValidationOutcome(StrEnum):
    """Effect of an observation on a knowledge item's claim."""

    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    INCONCLUSIVE = "inconclusive"


class ContradictionKind(StrEnum):
    """Distinguishes genuine conflicts from context-dependent differences."""

    GENUINE_CONTRADICTION = "genuine_contradiction"
    CONTEXT_DEPENDENT = "context_dependent"
    VERSION_DIFFERENCE = "version_difference"
    CONFIGURATION_DIFFERENCE = "configuration_difference"
    INSUFFICIENT_CONTEXT = "insufficient_context"
    DUPLICATE_OBSERVATION = "duplicate_observation"


class ReviewActionKind(StrEnum):
    """Permitted explicit human review actions."""

    VALIDATE = "validate"
    REJECT = "reject"
    RESOLVE_CONTRADICTION = "resolve_contradiction"
    CONFIRM_CONTRADICTION = "confirm_contradiction"
    MARK_CONTEXT_DEPENDENT = "mark_context_dependent"
    MARK_STALE = "mark_stale"
    REQUEST_REVALIDATION = "request_revalidation"
    RESTORE = "restore"


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _req_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value.strip()


def _req_schema(raw: Mapping[str, Any], label: str) -> str:
    ver = raw.get("schema_version")
    if ver != VALIDATION_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported {label} schema_version {ver!r}; expected {VALIDATION_SCHEMA_VERSION!r}."
        )
    return ver


def compute_independence_key(project_id: str, run_or_spec_id: str) -> str:
    """Compute a privacy-preserving one-way deduplication key."""
    _req_str("project_id", project_id)
    _req_str("run_or_spec_id", run_or_spec_id)
    return hashlib.sha256(f"{project_id.strip()}:{run_or_spec_id.strip()}".encode("utf-8")).hexdigest()


def compute_project_origin_hash(project_id: str) -> str:
    """Compute a one-way project-origin hash suitable for shared validation records."""
    _req_str("project_id", project_id)
    return hashlib.sha256(f"origin:{project_id.strip()}".encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ApplicabilityContext:
    """Structured technology/version context used for contradiction & freshness checks."""

    framework: str
    framework_version_range: str | None = None
    python_minor: str | None = None
    api_behavior_tag: str | None = None
    config_tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _req_str("framework", self.framework)
        if not isinstance(self.config_tags, tuple):
            raise ValueError("config_tags must be a tuple of strings.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "framework": self.framework,
            "framework_version_range": self.framework_version_range,
            "python_minor": self.python_minor,
            "api_behavior_tag": self.api_behavior_tag,
            "config_tags": list(self.config_tags),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ApplicabilityContext:
        return cls(
            framework=str(raw.get("framework", "")),
            framework_version_range=raw.get("framework_version_range"),
            python_minor=raw.get("python_minor"),
            api_behavior_tag=raw.get("api_behavior_tag"),
            config_tags=tuple(raw.get("config_tags", ())),
        )


@dataclass(frozen=True)
class ValidationObservation:
    """Immutable evidence entry supporting, contradicting, or inconclusive on an item."""

    observation_id: str
    schema_version: str
    knowledge_id: str
    knowledge_content_sha256: str
    source_kind: ValidationEvidenceSourceKind
    source_id: str
    source_sha256: str
    independence_key: str
    project_origin_hash: str
    scope: MemoryScope
    outcome: ValidationOutcome
    context: ApplicabilityContext
    summary: str
    observed_at: str
    observation_sha256: str

    def __post_init__(self) -> None:
        _req_str("observation_id", self.observation_id)
        if self.schema_version != VALIDATION_SCHEMA_VERSION:
            raise ValueError(f"Unsupported schema_version: {self.schema_version!r}.")
        _req_str("knowledge_id", self.knowledge_id)
        _req_str("knowledge_content_sha256", self.knowledge_content_sha256)
        _req_str("source_id", self.source_id)
        _req_str("source_sha256", self.source_sha256)
        _req_str("independence_key", self.independence_key)
        _req_str("project_origin_hash", self.project_origin_hash)
        _req_str("summary", self.summary)
        _req_str("observed_at", self.observed_at)
        _req_str("observation_sha256", self.observation_sha256)

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "observation_id": self.observation_id,
            "knowledge_id": self.knowledge_id,
            "knowledge_content_sha256": self.knowledge_content_sha256,
            "source_kind": self.source_kind.value,
            "source_id": self.source_id,
            "source_sha256": self.source_sha256,
            "independence_key": self.independence_key,
            "project_origin_hash": self.project_origin_hash,
            "scope": self.scope.value,
            "outcome": self.outcome.value,
            "context": self.context.to_dict(),
            "summary": self.summary,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.canonical_payload()
        data["observed_at"] = self.observed_at
        data["observation_sha256"] = self.observation_sha256
        return data

    @classmethod
    def compute_sha256(cls, payload: Mapping[str, Any]) -> str:
        return _canonical_sha256(payload)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ValidationObservation:
        _req_schema(raw, "ValidationObservation")
        obs = cls(
            observation_id=str(raw.get("observation_id", "")),
            schema_version=VALIDATION_SCHEMA_VERSION,
            knowledge_id=str(raw.get("knowledge_id", "")),
            knowledge_content_sha256=str(raw.get("knowledge_content_sha256", "")),
            source_kind=ValidationEvidenceSourceKind(str(raw.get("source_kind", ""))),
            source_id=str(raw.get("source_id", "")),
            source_sha256=str(raw.get("source_sha256", "")),
            independence_key=str(raw.get("independence_key", "")),
            project_origin_hash=str(raw.get("project_origin_hash", "")),
            scope=MemoryScope(str(raw.get("scope", ""))),
            outcome=ValidationOutcome(str(raw.get("outcome", ""))),
            context=ApplicabilityContext.from_dict(raw.get("context", {})),
            summary=str(raw.get("summary", "")),
            observed_at=str(raw.get("observed_at", "")),
            observation_sha256=str(raw.get("observation_sha256", "")),
        )
        if obs.observation_sha256 != _canonical_sha256(obs.canonical_payload()):
            raise ValueError("ValidationObservation integrity mismatch: observation_sha256.")
        return obs


@dataclass(frozen=True)
class ConfidenceBreakdown:
    """Explainable deterministic breakdown behind a calibrated confidence tier."""

    calibrated_confidence: KnowledgeConfidence
    independent_supporting_runs: int
    distinct_project_origins: int
    independent_contradicting_runs: int
    evidence_tier_score: int
    has_human_validation: bool
    is_stale: bool
    is_disputed: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "calibrated_confidence": self.calibrated_confidence.value,
            "independent_supporting_runs": self.independent_supporting_runs,
            "distinct_project_origins": self.distinct_project_origins,
            "independent_contradicting_runs": self.independent_contradicting_runs,
            "evidence_tier_score": self.evidence_tier_score,
            "has_human_validation": self.has_human_validation,
            "is_stale": self.is_stale,
            "is_disputed": self.is_disputed,
            "reasons": list(self.reasons),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ConfidenceBreakdown:
        return cls(
            calibrated_confidence=KnowledgeConfidence(str(raw.get("calibrated_confidence", ""))),
            independent_supporting_runs=int(raw.get("independent_supporting_runs", 0)),
            distinct_project_origins=int(raw.get("distinct_project_origins", 0)),
            independent_contradicting_runs=int(raw.get("independent_contradicting_runs", 0)),
            evidence_tier_score=int(raw.get("evidence_tier_score", 0)),
            has_human_validation=bool(raw.get("has_human_validation", False)),
            is_stale=bool(raw.get("is_stale", False)),
            is_disputed=bool(raw.get("is_disputed", False)),
            reasons=tuple(raw.get("reasons", ())),
        )


@dataclass(frozen=True)
class ContradictionRecord:
    """Recorded conflict or context-dependent difference between two observations."""

    contradiction_id: str
    schema_version: str
    knowledge_id: str
    kind: ContradictionKind
    observation_a_id: str
    observation_b_id: str
    explanation: str
    resolved: bool
    resolution_note: str | None
    recorded_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "contradiction_id": self.contradiction_id,
            "schema_version": self.schema_version,
            "knowledge_id": self.knowledge_id,
            "kind": self.kind.value,
            "observation_a_id": self.observation_a_id,
            "observation_b_id": self.observation_b_id,
            "explanation": self.explanation,
            "resolved": self.resolved,
            "resolution_note": self.resolution_note,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ContradictionRecord:
        _req_schema(raw, "ContradictionRecord")
        return cls(
            contradiction_id=str(raw.get("contradiction_id", "")),
            schema_version=VALIDATION_SCHEMA_VERSION,
            knowledge_id=str(raw.get("knowledge_id", "")),
            kind=ContradictionKind(str(raw.get("kind", ""))),
            observation_a_id=str(raw.get("observation_a_id", "")),
            observation_b_id=str(raw.get("observation_b_id", "")),
            explanation=str(raw.get("explanation", "")),
            resolved=bool(raw.get("resolved", False)),
            resolution_note=raw.get("resolution_note"),
            recorded_at=str(raw.get("recorded_at", "")),
        )


@dataclass(frozen=True)
class ValidationReviewDecision:
    """Explicit human review record (``reviewer_id`` is audit metadata, not crypto auth)."""

    review_id: str
    schema_version: str
    knowledge_id: str
    knowledge_content_sha256: str
    action: ReviewActionKind
    previous_state: ReliabilityState
    new_state: ReliabilityState
    reviewer_id: str
    reason: str
    recorded_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "review_id": self.review_id,
            "schema_version": self.schema_version,
            "knowledge_id": self.knowledge_id,
            "knowledge_content_sha256": self.knowledge_content_sha256,
            "action": self.action.value,
            "previous_state": self.previous_state.value,
            "new_state": self.new_state.value,
            "reviewer_id": self.reviewer_id,
            "reason": self.reason,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ValidationReviewDecision:
        _req_schema(raw, "ValidationReviewDecision")
        return cls(
            review_id=str(raw.get("review_id", "")),
            schema_version=VALIDATION_SCHEMA_VERSION,
            knowledge_id=str(raw.get("knowledge_id", "")),
            knowledge_content_sha256=str(raw.get("knowledge_content_sha256", "")),
            action=ReviewActionKind(str(raw.get("action", ""))),
            previous_state=ReliabilityState(str(raw.get("previous_state", ""))),
            new_state=ReliabilityState(str(raw.get("new_state", ""))),
            reviewer_id=str(raw.get("reviewer_id", "")),
            reason=str(raw.get("reason", "")),
            recorded_at=str(raw.get("recorded_at", "")),
        )


@dataclass(frozen=True)
class ValidationAssessment:
    """Snapshot combining an item's current reliability state, confidence, and flags."""

    assessment_id: str
    schema_version: str
    knowledge_id: str
    knowledge_content_sha256: str
    reliability_state: ReliabilityState
    confidence_breakdown: ConfidenceBreakdown
    revalidation_suggested: bool
    freshness_reasons: tuple[str, ...]
    assessed_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "assessment_id": self.assessment_id,
            "schema_version": self.schema_version,
            "knowledge_id": self.knowledge_id,
            "knowledge_content_sha256": self.knowledge_content_sha256,
            "reliability_state": self.reliability_state.value,
            "confidence_breakdown": self.confidence_breakdown.to_dict(),
            "revalidation_suggested": self.revalidation_suggested,
            "freshness_reasons": list(self.freshness_reasons),
            "assessed_at": self.assessed_at,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ValidationAssessment:
        _req_schema(raw, "ValidationAssessment")
        return cls(
            assessment_id=str(raw.get("assessment_id", "")),
            schema_version=VALIDATION_SCHEMA_VERSION,
            knowledge_id=str(raw.get("knowledge_id", "")),
            knowledge_content_sha256=str(raw.get("knowledge_content_sha256", "")),
            reliability_state=ReliabilityState(str(raw.get("reliability_state", ""))),
            confidence_breakdown=ConfidenceBreakdown.from_dict(raw.get("confidence_breakdown", {})),
            revalidation_suggested=bool(raw.get("revalidation_suggested", False)),
            freshness_reasons=tuple(raw.get("freshness_reasons", ())),
            assessed_at=str(raw.get("assessed_at", "")),
        )
