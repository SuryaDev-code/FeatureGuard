"""Immutable coverage, assertion-strength, and sufficiency models for M18.

Invariants:
    - Static (M5/M10) and historical (M16/M17) evidence can NEVER be recorded
      as runtime-verified coverage.
    - No raw response bodies, headers, credentials, or secrets may be stored.
    - M18 assessments are strictly advisory and never alter M4 verdicts.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
import hashlib
import json
from typing import Any

from featureguard.coverage.config import CoverageLimits

COVERAGE_SCHEMA_VERSION = "1.0"

_FORBIDDEN_KEYS = frozenset(
    {
        "response_body",
        "raw_body",
        "request_body",
        "headers",
        "response_headers",
        "request_headers",
        "authorization",
        "password",
        "passwd",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "secret",
        "client_secret",
        "private_key",
        "cookie",
        "set-cookie",
    }
)


class AssertionStrength(StrEnum):
    """Semantic strength of an individual deterministic runtime assertion."""

    WEAK = "weak"
    MODERATE = "moderate"
    STRONG = "strong"


class EvidenceSufficiency(StrEnum):
    """Adequacy of current runtime evidence for a requirement."""

    SUFFICIENT = "sufficient"
    PARTIAL = "partial"
    INSUFFICIENT = "insufficient"
    UNEXERCISED = "unexercised"


class CoverageDimension(StrEnum):
    """Orthogonal coverage dimensions tracked by M18."""

    ATOMIC_CLAIM = "atomic_claim"
    REQUIREMENT = "requirement"
    SCENARIO = "scenario"
    STATE_TRANSITION = "state_transition"
    NEGATIVE_CASE = "negative_case"
    BOUNDARY_CONDITION = "boundary_condition"
    STATIC_PATH = "static_path"


class CoverageStatus(StrEnum):
    """Deterministic exercise status for a single item or dimension."""

    COVERED = "covered"
    PARTIAL = "partial"
    UNEXERCISED = "unexercised"
    STATIC_ONLY_UNEXERCISED = "static_only_unexercised"
    UNKNOWN = "unknown"


class EvidenceLayer(StrEnum):
    """Origin trust layer of an evidence reference."""

    RUNTIME_OBSERVED = "runtime_observed"
    STATIC_ADVISORY = "static_advisory"
    HISTORICAL_HINT = "historical_hint"
    UNKNOWN = "unknown"


class CoverageGapKind(StrEnum):
    """Reason a requirement, claim, transition, or path lacks adequate evidence."""

    UNEXERCISED_CLAIM = "unexercised_claim"
    WEAK_ASSERTION_ONLY = "weak_assertion_only"
    UNEXERCISED_TRANSITION = "unexercised_transition"
    MISSING_NEGATIVE_CASE = "missing_negative_case"
    MISSING_BOUNDARY_CASE = "missing_boundary_case"
    STATIC_ONLY_PATH = "static_only_path"
    REDACTED_EVIDENCE = "redacted_evidence"
    ABORTED_OR_INCOMPLETE_TRACE = "aborted_or_incomplete_trace"


def _req_str(name: str, value: object, *, max_len: int | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    cleaned = value.strip()
    if max_len is not None and len(cleaned) > max_len:
        raise ValueError(f"{name} exceeds maximum length {max_len}.")
    return cleaned


def _req_non_neg_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer.")
    return value


def _req_schema(raw: Mapping[str, Any], label: str) -> str:
    ver = raw.get("schema_version")
    if ver != COVERAGE_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported {label} schema_version {ver!r}; expected {COVERAGE_SCHEMA_VERSION!r}."
        )
    return ver


def _reject_forbidden_keys(obj: Any, *, path: str = "$") -> None:
    if isinstance(obj, Mapping):
        for key, val in obj.items():
            key_str = str(key).strip().lower()
            if key_str in _FORBIDDEN_KEYS:
                raise ValueError(f"Forbidden raw/secret field '{key}' detected at {path}.")
            _reject_forbidden_keys(val, path=f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _reject_forbidden_keys(item, path=f"{path}[{idx}]")


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_coverage_id(prefix: str, *parts: str) -> str:
    """Compute a deterministic SHA-256 prefixed identifier."""
    _req_str("prefix", prefix)
    joined = "|".join(p.strip() for p in parts)
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


@dataclass(frozen=True)
class CoverageEvidenceRef:
    """Provenance-preserving reference without raw bodies, headers, or secrets."""

    ref_id: str
    layer: EvidenceLayer
    source_kind: str
    sequence_id: str | None = None
    step_id: str | None = None
    assertion_id: str | None = None
    location_summary: str | None = None

    def __post_init__(self) -> None:
        _req_str("ref_id", self.ref_id)
        if not isinstance(self.layer, EvidenceLayer):
            raise ValueError("layer must be an EvidenceLayer.")
        _req_str("source_kind", self.source_kind)
        if self.layer is EvidenceLayer.RUNTIME_OBSERVED:
            if not self.sequence_id and not self.assertion_id:
                raise ValueError(
                    "RUNTIME_OBSERVED evidence ref requires sequence_id or assertion_id."
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref_id": self.ref_id,
            "layer": self.layer.value,
            "source_kind": self.source_kind,
            "sequence_id": self.sequence_id,
            "step_id": self.step_id,
            "assertion_id": self.assertion_id,
            "location_summary": self.location_summary,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> CoverageEvidenceRef:
        if not isinstance(raw, Mapping):
            raise ValueError("CoverageEvidenceRef must be a mapping.")
        _reject_forbidden_keys(raw)
        return cls(
            ref_id=str(raw.get("ref_id", "")),
            layer=EvidenceLayer(str(raw.get("layer", ""))),
            source_kind=str(raw.get("source_kind", "")),
            sequence_id=raw.get("sequence_id"),
            step_id=raw.get("step_id"),
            assertion_id=raw.get("assertion_id"),
            location_summary=raw.get("location_summary"),
        )


@dataclass(frozen=True)
class ClaimCoverageEntry:
    """Coverage and assertion-strength record for a single authoritative claim."""

    requirement_id: str
    claim_ref: str
    status: CoverageStatus
    strongest_assertion: AssertionStrength | None
    evidence_layer: EvidenceLayer
    assertion_ids: tuple[str, ...] = ()
    evidence_refs: tuple[CoverageEvidenceRef, ...] = ()
    reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _req_str("requirement_id", self.requirement_id)
        _req_str("claim_ref", self.claim_ref)
        if not isinstance(self.status, CoverageStatus):
            raise ValueError("status must be a CoverageStatus.")
        if self.strongest_assertion is not None and not isinstance(
            self.strongest_assertion, AssertionStrength
        ):
            raise ValueError("strongest_assertion must be an AssertionStrength or None.")
        if not isinstance(self.evidence_layer, EvidenceLayer):
            raise ValueError("evidence_layer must be an EvidenceLayer.")
        if self.status in {CoverageStatus.COVERED, CoverageStatus.PARTIAL}:
            if self.evidence_layer is not EvidenceLayer.RUNTIME_OBSERVED:
                raise ValueError(
                    "Only RUNTIME_OBSERVED evidence may mark a claim COVERED or PARTIAL."
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "claim_ref": self.claim_ref,
            "status": self.status.value,
            "strongest_assertion": (
                self.strongest_assertion.value if self.strongest_assertion is not None else None
            ),
            "evidence_layer": self.evidence_layer.value,
            "assertion_ids": list(self.assertion_ids),
            "evidence_refs": [r.to_dict() for r in self.evidence_refs],
            "reasons": list(self.reasons),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ClaimCoverageEntry:
        if not isinstance(raw, Mapping):
            raise ValueError("ClaimCoverageEntry must be a mapping.")
        _reject_forbidden_keys(raw)
        sa = raw.get("strongest_assertion")
        return cls(
            requirement_id=str(raw.get("requirement_id", "")),
            claim_ref=str(raw.get("claim_ref", "")),
            status=CoverageStatus(str(raw.get("status", ""))),
            strongest_assertion=AssertionStrength(str(sa)) if sa is not None else None,
            evidence_layer=EvidenceLayer(str(raw.get("evidence_layer", ""))),
            assertion_ids=tuple(str(a) for a in raw.get("assertion_ids", ())),
            evidence_refs=tuple(
                CoverageEvidenceRef.from_dict(r) for r in raw.get("evidence_refs", ())
            ),
            reasons=tuple(str(r) for r in raw.get("reasons", ())),
        )


@dataclass(frozen=True)
class CoverageGap:
    """Actionable missing or weak verification coverage finding."""

    gap_id: str
    kind: CoverageGapKind
    dimension: CoverageDimension
    requirement_id: str | None
    claim_ref: str | None
    description: str
    evidence_layer: EvidenceLayer
    hypothesis_only: bool = False

    def __post_init__(self) -> None:
        _req_str("gap_id", self.gap_id)
        if not isinstance(self.kind, CoverageGapKind):
            raise ValueError("kind must be a CoverageGapKind.")
        if not isinstance(self.dimension, CoverageDimension):
            raise ValueError("dimension must be a CoverageDimension.")
        _req_str("description", self.description)
        if not isinstance(self.evidence_layer, EvidenceLayer):
            raise ValueError("evidence_layer must be an EvidenceLayer.")
        if not isinstance(self.hypothesis_only, bool):
            raise ValueError("hypothesis_only must be a boolean.")
        if self.evidence_layer is EvidenceLayer.HISTORICAL_HINT and not self.hypothesis_only:
            raise ValueError("HISTORICAL_HINT gaps must set hypothesis_only=True.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "gap_id": self.gap_id,
            "kind": self.kind.value,
            "dimension": self.dimension.value,
            "requirement_id": self.requirement_id,
            "claim_ref": self.claim_ref,
            "description": self.description,
            "evidence_layer": self.evidence_layer.value,
            "hypothesis_only": self.hypothesis_only,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> CoverageGap:
        if not isinstance(raw, Mapping):
            raise ValueError("CoverageGap must be a mapping.")
        _reject_forbidden_keys(raw)
        return cls(
            gap_id=str(raw.get("gap_id", "")),
            kind=CoverageGapKind(str(raw.get("kind", ""))),
            dimension=CoverageDimension(str(raw.get("dimension", ""))),
            requirement_id=raw.get("requirement_id"),
            claim_ref=raw.get("claim_ref"),
            description=str(raw.get("description", "")),
            evidence_layer=EvidenceLayer(str(raw.get("evidence_layer", ""))),
            hypothesis_only=bool(raw.get("hypothesis_only", False)),
        )


@dataclass(frozen=True)
class ScenarioRedundancyFinding:
    """Identifies a scenario that adds zero marginal coverage gain."""

    scenario_id: str
    marginal_gain: int
    subsumed_by_scenario_ids: tuple[str, ...] = ()
    reason: str = ""

    def __post_init__(self) -> None:
        _req_str("scenario_id", self.scenario_id)
        _req_non_neg_int("marginal_gain", self.marginal_gain)
        _req_str("reason", self.reason)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "marginal_gain": self.marginal_gain,
            "subsumed_by_scenario_ids": list(self.subsumed_by_scenario_ids),
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ScenarioRedundancyFinding:
        if not isinstance(raw, Mapping):
            raise ValueError("ScenarioRedundancyFinding must be a mapping.")
        _reject_forbidden_keys(raw)
        return cls(
            scenario_id=str(raw.get("scenario_id", "")),
            marginal_gain=_req_non_neg_int("marginal_gain", raw.get("marginal_gain", 0)),
            subsumed_by_scenario_ids=tuple(
                str(s) for s in raw.get("subsumed_by_scenario_ids", ())
            ),
            reason=str(raw.get("reason", "")),
        )


@dataclass(frozen=True)
class RequirementCoverageReport:
    """Requirement-level M18 assessment kept separate from M4 verdict fields."""

    requirement_id: str
    m4_verdict: str
    m4_implementation_status: str
    evidence_sufficiency: EvidenceSufficiency
    weak_assertion_count: int
    moderate_assertion_count: int
    strong_assertion_count: int
    claims: tuple[ClaimCoverageEntry, ...] = ()
    gaps: tuple[CoverageGap, ...] = ()
    advisory_note: str = ""

    def __post_init__(self) -> None:
        _req_str("requirement_id", self.requirement_id)
        _req_str("m4_verdict", self.m4_verdict)
        _req_str("m4_implementation_status", self.m4_implementation_status)
        if not isinstance(self.evidence_sufficiency, EvidenceSufficiency):
            raise ValueError("evidence_sufficiency must be an EvidenceSufficiency.")
        _req_non_neg_int("weak_assertion_count", self.weak_assertion_count)
        _req_non_neg_int("moderate_assertion_count", self.moderate_assertion_count)
        _req_non_neg_int("strong_assertion_count", self.strong_assertion_count)
        if self.evidence_sufficiency is EvidenceSufficiency.SUFFICIENT:
            if not self.claims:
                raise ValueError("SUFFICIENT requirement must include at least one claim.")
            if any(c.evidence_layer is not EvidenceLayer.RUNTIME_OBSERVED for c in self.claims):
                raise ValueError(
                    "SUFFICIENT requirement cannot rely on non-runtime claim evidence."
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "m4_verdict": self.m4_verdict,
            "m4_implementation_status": self.m4_implementation_status,
            "evidence_sufficiency": self.evidence_sufficiency.value,
            "assertion_strength_summary": {
                "weak": self.weak_assertion_count,
                "moderate": self.moderate_assertion_count,
                "strong": self.strong_assertion_count,
            },
            "claims": [c.to_dict() for c in self.claims],
            "gaps": [g.to_dict() for g in self.gaps],
            "advisory_note": self.advisory_note,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> RequirementCoverageReport:
        if not isinstance(raw, Mapping):
            raise ValueError("RequirementCoverageReport must be a mapping.")
        _reject_forbidden_keys(raw)
        strength = raw.get("assertion_strength_summary", {})
        if not isinstance(strength, Mapping):
            raise ValueError("assertion_strength_summary must be a mapping.")
        return cls(
            requirement_id=str(raw.get("requirement_id", "")),
            m4_verdict=str(raw.get("m4_verdict", "")),
            m4_implementation_status=str(raw.get("m4_implementation_status", "")),
            evidence_sufficiency=EvidenceSufficiency(str(raw.get("evidence_sufficiency", ""))),
            weak_assertion_count=_req_non_neg_int("weak", strength.get("weak", 0)),
            moderate_assertion_count=_req_non_neg_int("moderate", strength.get("moderate", 0)),
            strong_assertion_count=_req_non_neg_int("strong", strength.get("strong", 0)),
            claims=tuple(ClaimCoverageEntry.from_dict(c) for c in raw.get("claims", ())),
            gaps=tuple(CoverageGap.from_dict(g) for g in raw.get("gaps", ())),
            advisory_note=str(raw.get("advisory_note", "")),
        )


@dataclass(frozen=True)
class CoverageMatrix:
    """Root versioned, read-only M18 requirement-to-evidence coverage matrix."""

    coverage_id: str
    schema_version: str
    spec_id: str
    run_id: str | None
    requirements: tuple[RequirementCoverageReport, ...] = ()
    gaps: tuple[CoverageGap, ...] = ()
    redundancies: tuple[ScenarioRedundancyFinding, ...] = ()
    truncated: bool = False
    warnings: tuple[str, ...] = ()
    advisory_only: bool = True

    def __post_init__(self) -> None:
        _req_str("coverage_id", self.coverage_id)
        if self.schema_version != COVERAGE_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported CoverageMatrix schema_version {self.schema_version!r}."
            )
        _req_str("spec_id", self.spec_id)
        if self.advisory_only is not True:
            raise ValueError("CoverageMatrix must remain advisory_only=True.")
        if not isinstance(self.truncated, bool):
            raise ValueError("truncated must be a boolean.")

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "coverage_id": self.coverage_id,
            "spec_id": self.spec_id,
            "run_id": self.run_id,
            "requirements": [r.to_dict() for r in self.requirements],
            "gaps": [g.to_dict() for g in self.gaps],
            "redundancies": [f.to_dict() for f in self.redundancies],
            "truncated": self.truncated,
            "warnings": list(self.warnings),
            "advisory_only": self.advisory_only,
        }

    def content_sha256(self) -> str:
        return _canonical_sha256(self.canonical_payload())

    def to_dict(self) -> dict[str, Any]:
        data = self.canonical_payload()
        data["content_sha256"] = self.content_sha256()
        return data


def serialize_coverage_matrix(
    matrix: CoverageMatrix,
    *,
    limits: CoverageLimits | None = None,
) -> dict[str, Any]:
    """Deterministically serialize a CoverageMatrix with bounded-size checks."""
    active_limits = limits or CoverageLimits()
    if len(matrix.requirements) > active_limits.max_requirements:
        raise ValueError("CoverageMatrix exceeds max_requirements limit.")
    if len(matrix.gaps) > active_limits.max_gaps:
        raise ValueError("CoverageMatrix exceeds max_gaps limit.")
    if len(matrix.redundancies) > active_limits.max_redundancies:
        raise ValueError("CoverageMatrix exceeds max_redundancies limit.")
    payload = matrix.to_dict()
    _reject_forbidden_keys(payload)
    encoded_len = len(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    if encoded_len > active_limits.max_json_bytes:
        raise ValueError(
            f"Serialized CoverageMatrix exceeds max_json_bytes ({encoded_len} > {active_limits.max_json_bytes})."
        )
    return payload


def deserialize_coverage_matrix(
    raw: Mapping[str, Any],
    *,
    limits: CoverageLimits | None = None,
) -> CoverageMatrix:
    """Strictly validate and deserialize a CoverageMatrix mapping."""
    active_limits = limits or CoverageLimits()
    if not isinstance(raw, Mapping):
        raise ValueError("CoverageMatrix payload must be a mapping.")
    _req_schema(raw, "CoverageMatrix")
    _reject_forbidden_keys(raw)
    reqs_raw = raw.get("requirements", ())
    gaps_raw = raw.get("gaps", ())
    reds_raw = raw.get("redundancies", ())
    if not isinstance(reqs_raw, (list, tuple)) or len(reqs_raw) > active_limits.max_requirements:
        raise ValueError("requirements exceeds max_requirements or is invalid.")
    if not isinstance(gaps_raw, (list, tuple)) or len(gaps_raw) > active_limits.max_gaps:
        raise ValueError("gaps exceeds max_gaps or is invalid.")
    if not isinstance(reds_raw, (list, tuple)) or len(reds_raw) > active_limits.max_redundancies:
        raise ValueError("redundancies exceeds max_redundancies or is invalid.")

    encoded_len = len(json.dumps(dict(raw), sort_keys=True, separators=(",", ":")).encode("utf-8"))
    if encoded_len > active_limits.max_json_bytes:
        raise ValueError("CoverageMatrix payload exceeds max_json_bytes.")

    matrix = CoverageMatrix(
        coverage_id=str(raw.get("coverage_id", "")),
        schema_version=COVERAGE_SCHEMA_VERSION,
        spec_id=str(raw.get("spec_id", "")),
        run_id=raw.get("run_id"),
        requirements=tuple(RequirementCoverageReport.from_dict(r) for r in reqs_raw),
        gaps=tuple(CoverageGap.from_dict(g) for g in gaps_raw),
        redundancies=tuple(ScenarioRedundancyFinding.from_dict(f) for f in reds_raw),
        truncated=bool(raw.get("truncated", False)),
        warnings=tuple(str(w) for w in raw.get("warnings", ())),
        advisory_only=bool(raw.get("advisory_only", True)),
    )
    expected_sha = raw.get("content_sha256")
    if expected_sha is not None and expected_sha != matrix.content_sha256():
        raise ValueError("CoverageMatrix integrity mismatch: content_sha256.")
    return matrix
