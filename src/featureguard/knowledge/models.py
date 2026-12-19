"""Immutable domain models and serialization for FeatureGuard M16."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
import hashlib
import json
from typing import Any

KNOWLEDGE_SCHEMA_VERSION = "1.0"


class MemoryScope(StrEnum):
    """Isolation tier for experience and knowledge records."""

    PROJECT_LOCAL = "project_local"
    SHARED_GLOBAL = "shared_global"


class KnowledgeCategory(StrEnum):
    """Structured engineering knowledge categories."""

    ARCHITECTURE_PATTERN = "architecture_pattern"
    FRAMEWORK_PATTERN = "framework_pattern"
    DEFECT_PATTERN = "defect_pattern"
    VERIFICATION_STRATEGY = "verification_strategy"
    STATIC_ANALYSIS_LIMITATION = "static_analysis_limitation"
    API_RELATIONSHIP = "api_relationship"
    AUTH_PATTERN = "auth_pattern"
    DATA_LAYER_PATTERN = "data_layer_pattern"


class KnowledgeValidationStatus(StrEnum):
    """Lifecycle validation state (AI proposals always start unreviewed)."""

    CANDIDATE_UNREVIEWED = "candidate_unreviewed"
    VALIDATED_DETERMINISTIC = "validated_deterministic"
    HUMAN_APPROVED = "human_approved"
    DEPRECATED = "deprecated"
    REVOKED = "revoked"


class KnowledgeConfidence(StrEnum):
    """Discrete advisory confidence tier (no arbitrary float percentages)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class KnowledgeRelationshipKind(StrEnum):
    """Typed lightweight relationship between knowledge items."""

    DERIVED_FROM = "derived_from"
    RELATES_TO = "relates_to"
    MITIGATES = "mitigates"
    SUPERSEDES = "supersedes"
    CONFLICTS_WITH = "conflicts_with"


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _require_non_empty_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value.strip()


def _require_str_tuple(name: str, value: object) -> tuple[str, ...]:
    if not isinstance(value, tuple):
        raise ValueError(f"{name} must be a tuple of strings.")
    cleaned: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"{name} entries must be strings.")
        cleaned.append(item)
    return tuple(cleaned)


def _require_mapping(name: str, value: object) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be a JSON object.")
    return value


def _require_exact_schema_version(raw: Mapping[str, Any], label: str) -> str:
    version = raw.get("schema_version")
    if version != KNOWLEDGE_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported {label} schema_version {version!r}; expected {KNOWLEDGE_SCHEMA_VERSION!r}."
        )
    return version


@dataclass(frozen=True)
class KnowledgeSource:
    """Provenance link pointing back to the originating FeatureGuard artifact."""

    source_kind: str
    artifact_id: str
    artifact_sha256: str
    recorded_at: str

    def __post_init__(self) -> None:
        _require_non_empty_str("source_kind", self.source_kind)
        _require_non_empty_str("artifact_id", self.artifact_id)
        _require_non_empty_str("artifact_sha256", self.artifact_sha256)
        _require_non_empty_str("recorded_at", self.recorded_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_kind": self.source_kind,
            "artifact_id": self.artifact_id,
            "artifact_sha256": self.artifact_sha256,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> KnowledgeSource:
        data = _require_mapping("KnowledgeSource", raw)
        return cls(
            source_kind=str(data.get("source_kind", "")),
            artifact_id=str(data.get("artifact_id", "")),
            artifact_sha256=str(data.get("artifact_sha256", "")),
            recorded_at=str(data.get("recorded_at", "")),
        )


@dataclass(frozen=True)
class KnowledgeProvenance:
    """Origin metadata; ``project_id`` is stripped/omitted in ``SHARED_GLOBAL``."""

    project_id: str | None
    framework_tags: tuple[str, ...]
    sources: tuple[KnowledgeSource, ...]
    origin_sha256: str

    def __post_init__(self) -> None:
        if self.project_id is not None:
            _require_non_empty_str("project_id", self.project_id)
        _require_str_tuple("framework_tags", self.framework_tags)
        if not isinstance(self.sources, tuple):
            raise ValueError("sources must be a tuple of KnowledgeSource.")
        _require_non_empty_str("origin_sha256", self.origin_sha256)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_id": self.project_id,
            "framework_tags": list(self.framework_tags),
            "sources": [s.to_dict() for s in self.sources],
            "origin_sha256": self.origin_sha256,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> KnowledgeProvenance:
        data = _require_mapping("KnowledgeProvenance", raw)
        proj = data.get("project_id")
        if proj is not None and not isinstance(proj, str):
            raise ValueError("project_id must be a string or null.")
        fw = data.get("framework_tags")
        srcs = data.get("sources")
        if not isinstance(fw, list) or not isinstance(srcs, list):
            raise ValueError("framework_tags and sources must be lists.")
        return cls(
            project_id=proj,
            framework_tags=tuple(fw),
            sources=tuple(KnowledgeSource.from_dict(s) for s in srcs),
            origin_sha256=str(data.get("origin_sha256", "")),
        )


@dataclass(frozen=True)
class KnowledgeRelationship:
    """Lightweight typed edge between two knowledge records."""

    rel_kind: KnowledgeRelationshipKind
    source_id: str
    target_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.rel_kind, KnowledgeRelationshipKind):
            raise ValueError("rel_kind must be a KnowledgeRelationshipKind.")
        _require_non_empty_str("source_id", self.source_id)
        _require_non_empty_str("target_id", self.target_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_kind": self.rel_kind.value,
            "source_id": self.source_id,
            "target_id": self.target_id,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> KnowledgeRelationship:
        data = _require_mapping("KnowledgeRelationship", raw)
        return cls(
            rel_kind=KnowledgeRelationshipKind(str(data.get("rel_kind", ""))),
            source_id=str(data.get("source_id", "")),
            target_id=str(data.get("target_id", "")),
        )


@dataclass(frozen=True)
class ExperienceRecord:
    """Immutable project-local session snapshot (never directly shared globally)."""

    experience_id: str
    schema_version: str
    project_id: str
    recorded_at: str
    spec_hashes: tuple[str, ...]
    candidate_config_fingerprint: str | None
    pipeline_sha256: str | None
    detected_frameworks: tuple[str, ...]
    route_count: int
    symbol_count: int
    observed_verdict_counts: Mapping[str, int]
    gap_kinds: tuple[str, ...]
    defect_signatures: tuple[str, ...]
    successful_strategies: tuple[str, ...]
    previous_experience_id: str | None
    record_sha256: str

    def __post_init__(self) -> None:
        _require_non_empty_str("experience_id", self.experience_id)
        if self.schema_version != KNOWLEDGE_SCHEMA_VERSION:
            raise ValueError(f"Unsupported schema_version: {self.schema_version!r}.")
        _require_non_empty_str("project_id", self.project_id)
        _require_non_empty_str("recorded_at", self.recorded_at)
        _require_str_tuple("spec_hashes", self.spec_hashes)
        _require_str_tuple("detected_frameworks", self.detected_frameworks)
        _require_str_tuple("gap_kinds", self.gap_kinds)
        _require_str_tuple("defect_signatures", self.defect_signatures)
        _require_str_tuple("successful_strategies", self.successful_strategies)
        if self.route_count < 0 or self.symbol_count < 0:
            raise ValueError("Counts must be non-negative.")
        _require_non_empty_str("record_sha256", self.record_sha256)

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "experience_id": self.experience_id,
            "project_id": self.project_id,
            "spec_hashes": list(self.spec_hashes),
            "candidate_config_fingerprint": self.candidate_config_fingerprint,
            "pipeline_sha256": self.pipeline_sha256,
            "detected_frameworks": list(self.detected_frameworks),
            "route_count": self.route_count,
            "symbol_count": self.symbol_count,
            "observed_verdict_counts": dict(sorted(self.observed_verdict_counts.items())),
            "gap_kinds": list(self.gap_kinds),
            "defect_signatures": list(self.defect_signatures),
            "successful_strategies": list(self.successful_strategies),
            "previous_experience_id": self.previous_experience_id,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.canonical_payload()
        data["recorded_at"] = self.recorded_at
        data["record_sha256"] = self.record_sha256
        return data

    @classmethod
    def compute_sha256(cls, payload: Mapping[str, Any]) -> str:
        return _canonical_sha256(payload)


def serialize_experience_record(record: ExperienceRecord) -> dict[str, Any]:
    return record.to_dict()


def deserialize_experience_record(raw: Mapping[str, Any]) -> ExperienceRecord:
    data = _require_mapping("ExperienceRecord", raw)
    _require_exact_schema_version(data, "ExperienceRecord")
    verdicts = data.get("observed_verdict_counts")
    if not isinstance(verdicts, Mapping):
        raise ValueError("observed_verdict_counts must be a mapping.")
    record = ExperienceRecord(
        experience_id=str(data.get("experience_id", "")),
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        project_id=str(data.get("project_id", "")),
        recorded_at=str(data.get("recorded_at", "")),
        spec_hashes=tuple(data.get("spec_hashes", ())),
        candidate_config_fingerprint=data.get("candidate_config_fingerprint"),
        pipeline_sha256=data.get("pipeline_sha256"),
        detected_frameworks=tuple(data.get("detected_frameworks", ())),
        route_count=int(data.get("route_count", -1)),
        symbol_count=int(data.get("symbol_count", -1)),
        observed_verdict_counts={str(k): int(v) for k, v in verdicts.items()},
        gap_kinds=tuple(data.get("gap_kinds", ())),
        defect_signatures=tuple(data.get("defect_signatures", ())),
        successful_strategies=tuple(data.get("successful_strategies", ())),
        previous_experience_id=data.get("previous_experience_id"),
        record_sha256=str(data.get("record_sha256", "")),
    )
    expected = _canonical_sha256(record.canonical_payload())
    if record.record_sha256 != expected:
        raise ValueError("ExperienceRecord integrity check failed: record_sha256 mismatch.")
    return record


@dataclass(frozen=True)
class KnowledgeItem:
    """Advisory, provenance-preserving knowledge entry (project-local or shared)."""

    knowledge_id: str
    schema_version: str
    scope: MemoryScope
    category: KnowledgeCategory
    title: str
    summary: str
    pattern_tags: tuple[str, ...]
    framework_tags: tuple[str, ...]
    recommended_checks: tuple[str, ...]
    limitations: tuple[str, ...]
    confidence: KnowledgeConfidence
    validation_status: KnowledgeValidationStatus
    provenance: KnowledgeProvenance
    revision: int
    supersedes_id: str | None
    relationships: tuple[KnowledgeRelationship, ...]
    content_sha256: str
    advisory_only: bool = True

    def __post_init__(self) -> None:
        _require_non_empty_str("knowledge_id", self.knowledge_id)
        if self.schema_version != KNOWLEDGE_SCHEMA_VERSION:
            raise ValueError(f"Unsupported schema_version: {self.schema_version!r}.")
        if not isinstance(self.scope, MemoryScope):
            raise ValueError("scope must be a MemoryScope.")
        if not isinstance(self.category, KnowledgeCategory):
            raise ValueError("category must be a KnowledgeCategory.")
        _require_non_empty_str("title", self.title)
        _require_non_empty_str("summary", self.summary)
        _require_str_tuple("pattern_tags", self.pattern_tags)
        _require_str_tuple("framework_tags", self.framework_tags)
        _require_str_tuple("recommended_checks", self.recommended_checks)
        _require_str_tuple("limitations", self.limitations)
        if not isinstance(self.confidence, KnowledgeConfidence):
            raise ValueError("confidence must be a KnowledgeConfidence.")
        if not isinstance(self.validation_status, KnowledgeValidationStatus):
            raise ValueError("validation_status must be a KnowledgeValidationStatus.")
        if not isinstance(self.provenance, KnowledgeProvenance):
            raise ValueError("provenance must be a KnowledgeProvenance.")
        if self.scope is MemoryScope.SHARED_GLOBAL and self.provenance.project_id is not None:
            raise ValueError("SHARED_GLOBAL knowledge items must not retain project_id.")
        if isinstance(self.revision, bool) or not isinstance(self.revision, int) or self.revision < 1:
            raise ValueError("revision must be a positive integer.")
        if self.advisory_only is not True:
            raise ValueError("KnowledgeItem must remain strictly advisory_only=True.")
        _require_non_empty_str("content_sha256", self.content_sha256)

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "knowledge_id": self.knowledge_id,
            "scope": self.scope.value,
            "category": self.category.value,
            "title": self.title,
            "summary": self.summary,
            "pattern_tags": list(self.pattern_tags),
            "framework_tags": list(self.framework_tags),
            "recommended_checks": list(self.recommended_checks),
            "limitations": list(self.limitations),
            "confidence": self.confidence.value,
            "validation_status": self.validation_status.value,
            "provenance": self.provenance.to_dict(),
            "revision": self.revision,
            "supersedes_id": self.supersedes_id,
            "relationships": [r.to_dict() for r in self.relationships],
            "advisory_only": True,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.canonical_payload()
        data["content_sha256"] = self.content_sha256
        return data

    @classmethod
    def compute_sha256(cls, payload: Mapping[str, Any]) -> str:
        return _canonical_sha256(payload)


def serialize_knowledge_item(item: KnowledgeItem) -> dict[str, Any]:
    return item.to_dict()


def deserialize_knowledge_item(raw: Mapping[str, Any]) -> KnowledgeItem:
    data = _require_mapping("KnowledgeItem", raw)
    _require_exact_schema_version(data, "KnowledgeItem")
    if data.get("advisory_only") is not True:
        raise ValueError("KnowledgeItem must have advisory_only=true.")
    rels_raw = data.get("relationships", [])
    if not isinstance(rels_raw, list):
        raise ValueError("relationships must be a list.")
    item = KnowledgeItem(
        knowledge_id=str(data.get("knowledge_id", "")),
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        scope=MemoryScope(str(data.get("scope", ""))),
        category=KnowledgeCategory(str(data.get("category", ""))),
        title=str(data.get("title", "")),
        summary=str(data.get("summary", "")),
        pattern_tags=tuple(data.get("pattern_tags", ())),
        framework_tags=tuple(data.get("framework_tags", ())),
        recommended_checks=tuple(data.get("recommended_checks", ())),
        limitations=tuple(data.get("limitations", ())),
        confidence=KnowledgeConfidence(str(data.get("confidence", ""))),
        validation_status=KnowledgeValidationStatus(str(data.get("validation_status", ""))),
        provenance=KnowledgeProvenance.from_dict(data.get("provenance", {})),
        revision=int(data.get("revision", 0)),
        supersedes_id=data.get("supersedes_id"),
        relationships=tuple(KnowledgeRelationship.from_dict(r) for r in rels_raw),
        content_sha256=str(data.get("content_sha256", "")),
        advisory_only=True,
    )
    expected = _canonical_sha256(item.canonical_payload())
    if item.content_sha256 != expected:
        raise ValueError("KnowledgeItem integrity check failed: content_sha256 mismatch.")
    return item


@dataclass(frozen=True)
class KnowledgeRevision:
    """Append-only audit record for reversible knowledge status transitions."""

    revision_id: str
    schema_version: str
    knowledge_id: str
    revision: int
    action: str
    previous_status: KnowledgeValidationStatus | None
    new_status: KnowledgeValidationStatus
    reason: str
    actor: str
    recorded_at: str

    def __post_init__(self) -> None:
        _require_non_empty_str("revision_id", self.revision_id)
        if self.schema_version != KNOWLEDGE_SCHEMA_VERSION:
            raise ValueError(f"Unsupported schema_version: {self.schema_version!r}.")
        _require_non_empty_str("knowledge_id", self.knowledge_id)
        if isinstance(self.revision, bool) or not isinstance(self.revision, int) or self.revision < 1:
            raise ValueError("revision must be a positive integer.")
        _require_non_empty_str("action", self.action)
        _require_non_empty_str("reason", self.reason)
        _require_non_empty_str("actor", self.actor)
        _require_non_empty_str("recorded_at", self.recorded_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "revision_id": self.revision_id,
            "schema_version": self.schema_version,
            "knowledge_id": self.knowledge_id,
            "revision": self.revision,
            "action": self.action,
            "previous_status": self.previous_status.value if self.previous_status else None,
            "new_status": self.new_status.value,
            "reason": self.reason,
            "actor": self.actor,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> KnowledgeRevision:
        data = _require_mapping("KnowledgeRevision", raw)
        _require_exact_schema_version(data, "KnowledgeRevision")
        prev = data.get("previous_status")
        return cls(
            revision_id=str(data.get("revision_id", "")),
            schema_version=KNOWLEDGE_SCHEMA_VERSION,
            knowledge_id=str(data.get("knowledge_id", "")),
            revision=int(data.get("revision", 0)),
            action=str(data.get("action", "")),
            previous_status=KnowledgeValidationStatus(str(prev)) if prev is not None else None,
            new_status=KnowledgeValidationStatus(str(data.get("new_status", ""))),
            reason=str(data.get("reason", "")),
            actor=str(data.get("actor", "")),
            recorded_at=str(data.get("recorded_at", "")),
        )
