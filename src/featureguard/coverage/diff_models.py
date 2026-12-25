"""Immutable verification diff models and deterministic classification rules (M21.1).

Reuses existing M4 ``OracleVerdictKind``, M18 ``CoverageStatus`` /
``EvidenceSufficiency``, and M18/M19 ``AssertionStrength`` without inventing
numeric strength scores or collapsing distinct verdict states.

Invariants:
    - Pure, deterministic, immutable models with zero filesystem/network I/O.
    - Missing M19 sidecars or missing coverage always map to explicit
      ``UNAVAILABLE`` states (never zero coverage or fabricated removals).
    - Summary counts are derived solely from underlying diff tuples.
    - Incompatible specifications fail closed unless explicitly marked.
    - Historical run evidence is never modified.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
import hashlib
import json
import re
from typing import Any

from featureguard.coverage.models import (
    AssertionStrength,
    CoverageStatus,
    EvidenceSufficiency,
)
from featureguard.oracle.models import OracleVerdictKind

VERIFICATION_DIFF_SCHEMA_VERSION = "1.0"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_STRENGTH_ORDER: dict[AssertionStrength, int] = {
    AssertionStrength.WEAK: 0,
    AssertionStrength.MODERATE: 1,
    AssertionStrength.STRONG: 2,
}

_SUFFICIENCY_ORDER: dict[EvidenceSufficiency, int] = {
    EvidenceSufficiency.UNEXERCISED: 0,
    EvidenceSufficiency.INSUFFICIENT: 1,
    EvidenceSufficiency.PARTIAL: 2,
    EvidenceSufficiency.SUFFICIENT: 3,
}

_DIFF_TOP_KEYS = frozenset(
    {
        "schema_version",
        "identity",
        "verdict_diffs",
        "strength_diffs",
        "coverage_diffs",
        "summary",
        "sidecars_available",
        "coverage_available",
        "inventories_comparable",
        "duplicate_ids",
        "warnings",
        "content_sha256",
    }
)


class VerdictTransitionKind(StrEnum):
    """Deterministic M4 verdict transition between baseline and candidate runs."""

    PASS_TO_FAIL = "pass_to_fail"
    FAIL_TO_PASS = "fail_to_pass"
    UNCHANGED = "unchanged"
    OTHER_CHANGE = "other_change"
    NEW = "new"
    REMOVED = "removed"
    UNAVAILABLE = "unavailable"


class StrengthTransitionKind(StrEnum):
    """Deterministic M18/M19 assertion-strength transition."""

    STRONGER = "stronger"
    WEAKER = "weaker"
    UNCHANGED = "unchanged"
    NEW = "new"
    REMOVED = "removed"
    UNAVAILABLE = "unavailable"


class CoverageChangeKind(StrEnum):
    """Deterministic M18 coverage / sufficiency change."""

    NEWLY_COVERED = "newly_covered"
    COVERAGE_LOST = "coverage_lost"
    UNCHANGED = "unchanged"
    SUFFICIENCY_GAINED = "sufficiency_gained"
    SUFFICIENCY_LOST = "sufficiency_lost"
    UNAVAILABLE = "unavailable"


def _req_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value.strip()


def _req_opt_str(name: str, value: object) -> str | None:
    if value is None:
        return None
    return _req_str(name, value)


def _req_sha256(name: str, value: object) -> str:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise ValueError(f"{name} must be a 64-character lowercase hex SHA-256.")
    return value


def _req_opt_hashes(name: str, value: object) -> tuple[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, (tuple, list)) or len(value) != 2:
        raise ValueError(f"{name} must be a 2-tuple of SHA-256 hex strings or None.")
    return (_req_sha256(f"{name}[0]", value[0]), _req_sha256(f"{name}[1]", value[1]))


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def detect_duplicate_ids(ids: Sequence[str]) -> tuple[str, ...]:
    """Return sorted duplicate identifiers present in ``ids``."""
    counts = Counter(ids)
    return tuple(sorted(item for item, count in counts.items() if count > 1))


def classify_verdict_transition(
    baseline: OracleVerdictKind | None,
    candidate: OracleVerdictKind | None,
    *,
    inventories_comparable: bool = True,
) -> VerdictTransitionKind:
    """Classify a single requirement verdict transition without collapsing states."""
    if baseline is None and candidate is None:
        return VerdictTransitionKind.UNAVAILABLE
    if baseline is None:
        return VerdictTransitionKind.NEW if inventories_comparable else VerdictTransitionKind.UNAVAILABLE
    if candidate is None:
        return VerdictTransitionKind.REMOVED if inventories_comparable else VerdictTransitionKind.UNAVAILABLE
    if baseline is candidate:
        return VerdictTransitionKind.UNCHANGED
    if baseline is OracleVerdictKind.PASS and candidate is OracleVerdictKind.FAIL:
        return VerdictTransitionKind.PASS_TO_FAIL
    if baseline is OracleVerdictKind.FAIL and candidate is OracleVerdictKind.PASS:
        return VerdictTransitionKind.FAIL_TO_PASS
    return VerdictTransitionKind.OTHER_CHANGE


def classify_strength_transition(
    baseline: AssertionStrength | None,
    candidate: AssertionStrength | None,
    *,
    sidecars_available: bool = True,
    inventories_comparable: bool = True,
) -> StrengthTransitionKind:
    """Classify an assertion-strength transition using ordinal M18/M19 strength."""
    if not sidecars_available:
        return StrengthTransitionKind.UNAVAILABLE
    if baseline is None and candidate is None:
        return StrengthTransitionKind.UNAVAILABLE
    if baseline is None:
        return StrengthTransitionKind.NEW if inventories_comparable else StrengthTransitionKind.UNAVAILABLE
    if candidate is None:
        return StrengthTransitionKind.REMOVED if inventories_comparable else StrengthTransitionKind.UNAVAILABLE
    b_rank = _STRENGTH_ORDER[baseline]
    c_rank = _STRENGTH_ORDER[candidate]
    if c_rank > b_rank:
        return StrengthTransitionKind.STRONGER
    if c_rank < b_rank:
        return StrengthTransitionKind.WEAKER
    return StrengthTransitionKind.UNCHANGED


def classify_coverage_change(
    baseline_status: CoverageStatus | None,
    candidate_status: CoverageStatus | None,
    *,
    baseline_sufficiency: EvidenceSufficiency | None = None,
    candidate_sufficiency: EvidenceSufficiency | None = None,
    coverage_available: bool = True,
) -> CoverageChangeKind:
    """Classify a requirement coverage / sufficiency change."""
    if not coverage_available:
        return CoverageChangeKind.UNAVAILABLE
    if baseline_status is None or candidate_status is None:
        return CoverageChangeKind.UNAVAILABLE
    if (
        baseline_status is CoverageStatus.UNKNOWN
        or candidate_status is CoverageStatus.UNKNOWN
    ):
        return CoverageChangeKind.UNAVAILABLE

    b_cov = baseline_status is CoverageStatus.COVERED
    c_cov = candidate_status is CoverageStatus.COVERED
    if not b_cov and c_cov:
        return CoverageChangeKind.NEWLY_COVERED
    if b_cov and not c_cov:
        return CoverageChangeKind.COVERAGE_LOST

    if baseline_sufficiency is not None and candidate_sufficiency is not None:
        b_s = _SUFFICIENCY_ORDER[baseline_sufficiency]
        c_s = _SUFFICIENCY_ORDER[candidate_sufficiency]
        if c_s > b_s:
            return CoverageChangeKind.SUFFICIENCY_GAINED
        if c_s < b_s:
            return CoverageChangeKind.SUFFICIENCY_LOST

    return CoverageChangeKind.UNCHANGED


@dataclass(frozen=True)
class RunComparisonIdentity:
    """Immutable identity and compatibility binding for a two-run comparison."""

    baseline_run_id: str
    candidate_run_id: str
    spec_id: str | None = None
    baseline_spec_hashes: tuple[str, str] | None = None
    candidate_spec_hashes: tuple[str, str] | None = None
    baseline_spec_id: str | None = None
    candidate_spec_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "baseline_run_id", _req_str("baseline_run_id", self.baseline_run_id))
        object.__setattr__(self, "candidate_run_id", _req_str("candidate_run_id", self.candidate_run_id))
        object.__setattr__(self, "spec_id", _req_opt_str("spec_id", self.spec_id))
        object.__setattr__(self, "baseline_spec_id", _req_opt_str("baseline_spec_id", self.baseline_spec_id))
        object.__setattr__(self, "candidate_spec_id", _req_opt_str("candidate_spec_id", self.candidate_spec_id))
        object.__setattr__(
            self, "baseline_spec_hashes", _req_opt_hashes("baseline_spec_hashes", self.baseline_spec_hashes)
        )
        object.__setattr__(
            self, "candidate_spec_hashes", _req_opt_hashes("candidate_spec_hashes", self.candidate_spec_hashes)
        )
        # Fail closed on explicitly incompatible specifications
        if (
            self.baseline_spec_id is not None
            and self.candidate_spec_id is not None
            and self.baseline_spec_id != self.candidate_spec_id
        ):
            raise ValueError(
                f"Cannot compare runs for different specifications: "
                f"{self.baseline_spec_id!r} vs {self.candidate_spec_id!r}."
            )
        if (
            self.baseline_spec_hashes is not None
            and self.candidate_spec_hashes is not None
            and self.baseline_spec_hashes != self.candidate_spec_hashes
        ):
            raise ValueError(
                "Cannot silently compare runs with mismatched specification hashes."
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_run_id": self.baseline_run_id,
            "candidate_run_id": self.candidate_run_id,
            "spec_id": self.spec_id,
            "baseline_spec_id": self.baseline_spec_id,
            "candidate_spec_id": self.candidate_spec_id,
            "baseline_spec_hashes": list(self.baseline_spec_hashes) if self.baseline_spec_hashes else None,
            "candidate_spec_hashes": list(self.candidate_spec_hashes) if self.candidate_spec_hashes else None,
        }


@dataclass(frozen=True)
class RequirementVerdictDiff:
    requirement_id: str
    baseline_verdict: OracleVerdictKind | None
    candidate_verdict: OracleVerdictKind | None
    transition: VerdictTransitionKind
    note: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "requirement_id", _req_str("requirement_id", self.requirement_id))
        if self.baseline_verdict is not None and not isinstance(self.baseline_verdict, OracleVerdictKind):
            raise ValueError("baseline_verdict must be an OracleVerdictKind or None.")
        if self.candidate_verdict is not None and not isinstance(self.candidate_verdict, OracleVerdictKind):
            raise ValueError("candidate_verdict must be an OracleVerdictKind or None.")
        if not isinstance(self.transition, VerdictTransitionKind):
            raise ValueError("transition must be a VerdictTransitionKind.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "baseline_verdict": self.baseline_verdict.value if self.baseline_verdict else None,
            "candidate_verdict": self.candidate_verdict.value if self.candidate_verdict else None,
            "transition": self.transition.value,
            "note": self.note,
        }


@dataclass(frozen=True)
class AssertionStrengthDiff:
    assertion_id: str
    requirement_id: str
    baseline_strength: AssertionStrength | None
    candidate_strength: AssertionStrength | None
    transition: StrengthTransitionKind
    note: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "assertion_id", _req_str("assertion_id", self.assertion_id))
        object.__setattr__(self, "requirement_id", _req_str("requirement_id", self.requirement_id))
        if self.baseline_strength is not None and not isinstance(self.baseline_strength, AssertionStrength):
            raise ValueError("baseline_strength must be an AssertionStrength or None.")
        if self.candidate_strength is not None and not isinstance(self.candidate_strength, AssertionStrength):
            raise ValueError("candidate_strength must be an AssertionStrength or None.")
        if not isinstance(self.transition, StrengthTransitionKind):
            raise ValueError("transition must be a StrengthTransitionKind.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "assertion_id": self.assertion_id,
            "requirement_id": self.requirement_id,
            "baseline_strength": self.baseline_strength.value if self.baseline_strength else None,
            "candidate_strength": self.candidate_strength.value if self.candidate_strength else None,
            "transition": self.transition.value,
            "note": self.note,
        }


@dataclass(frozen=True)
class RequirementCoverageDiff:
    requirement_id: str
    baseline_status: CoverageStatus | None
    candidate_status: CoverageStatus | None
    baseline_sufficiency: EvidenceSufficiency | None
    candidate_sufficiency: EvidenceSufficiency | None
    change: CoverageChangeKind
    note: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "requirement_id", _req_str("requirement_id", self.requirement_id))
        if self.baseline_status is not None and not isinstance(self.baseline_status, CoverageStatus):
            raise ValueError("baseline_status must be a CoverageStatus or None.")
        if self.candidate_status is not None and not isinstance(self.candidate_status, CoverageStatus):
            raise ValueError("candidate_status must be a CoverageStatus or None.")
        if self.baseline_sufficiency is not None and not isinstance(
            self.baseline_sufficiency, EvidenceSufficiency
        ):
            raise ValueError("baseline_sufficiency must be an EvidenceSufficiency or None.")
        if self.candidate_sufficiency is not None and not isinstance(
            self.candidate_sufficiency, EvidenceSufficiency
        ):
            raise ValueError("candidate_sufficiency must be an EvidenceSufficiency or None.")
        if not isinstance(self.change, CoverageChangeKind):
            raise ValueError("change must be a CoverageChangeKind.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "baseline_status": self.baseline_status.value if self.baseline_status else None,
            "candidate_status": self.candidate_status.value if self.candidate_status else None,
            "baseline_sufficiency": self.baseline_sufficiency.value if self.baseline_sufficiency else None,
            "candidate_sufficiency": self.candidate_sufficiency.value if self.candidate_sufficiency else None,
            "change": self.change.value,
            "note": self.note,
        }


@dataclass(frozen=True)
class VerificationDiffSummary:
    """Counts derived strictly from the underlying diff records."""

    verdict_regressions: int
    verdict_improvements: int
    verdict_unchanged: int
    verdict_other_changes: int
    verdict_new: int
    verdict_removed: int
    verdict_unavailable: int
    strength_regressions: int
    strength_improvements: int
    strength_unchanged: int
    strength_new: int
    strength_removed: int
    strength_unavailable: int
    coverage_gains: int
    coverage_losses: int
    coverage_unchanged: int
    coverage_unavailable: int

    def to_dict(self) -> dict[str, int]:
        return {
            "verdict_regressions": self.verdict_regressions,
            "verdict_improvements": self.verdict_improvements,
            "verdict_unchanged": self.verdict_unchanged,
            "verdict_other_changes": self.verdict_other_changes,
            "verdict_new": self.verdict_new,
            "verdict_removed": self.verdict_removed,
            "verdict_unavailable": self.verdict_unavailable,
            "strength_regressions": self.strength_regressions,
            "strength_improvements": self.strength_improvements,
            "strength_unchanged": self.strength_unchanged,
            "strength_new": self.strength_new,
            "strength_removed": self.strength_removed,
            "strength_unavailable": self.strength_unavailable,
            "coverage_gains": self.coverage_gains,
            "coverage_losses": self.coverage_losses,
            "coverage_unchanged": self.coverage_unchanged,
            "coverage_unavailable": self.coverage_unavailable,
        }


def compute_diff_summary(
    verdict_diffs: Sequence[RequirementVerdictDiff],
    strength_diffs: Sequence[AssertionStrengthDiff],
    coverage_diffs: Sequence[RequirementCoverageDiff],
) -> VerificationDiffSummary:
    """Derive summary counters exclusively from underlying diff records."""
    v_counts = Counter(d.transition for d in verdict_diffs)
    s_counts = Counter(d.transition for d in strength_diffs)
    c_counts = Counter(d.change for d in coverage_diffs)
    return VerificationDiffSummary(
        verdict_regressions=v_counts[VerdictTransitionKind.PASS_TO_FAIL],
        verdict_improvements=v_counts[VerdictTransitionKind.FAIL_TO_PASS],
        verdict_unchanged=v_counts[VerdictTransitionKind.UNCHANGED],
        verdict_other_changes=v_counts[VerdictTransitionKind.OTHER_CHANGE],
        verdict_new=v_counts[VerdictTransitionKind.NEW],
        verdict_removed=v_counts[VerdictTransitionKind.REMOVED],
        verdict_unavailable=v_counts[VerdictTransitionKind.UNAVAILABLE],
        strength_regressions=s_counts[StrengthTransitionKind.WEAKER],
        strength_improvements=s_counts[StrengthTransitionKind.STRONGER],
        strength_unchanged=s_counts[StrengthTransitionKind.UNCHANGED],
        strength_new=s_counts[StrengthTransitionKind.NEW],
        strength_removed=s_counts[StrengthTransitionKind.REMOVED],
        strength_unavailable=s_counts[StrengthTransitionKind.UNAVAILABLE],
        coverage_gains=(
            c_counts[CoverageChangeKind.NEWLY_COVERED]
            + c_counts[CoverageChangeKind.SUFFICIENCY_GAINED]
        ),
        coverage_losses=(
            c_counts[CoverageChangeKind.COVERAGE_LOST]
            + c_counts[CoverageChangeKind.SUFFICIENCY_LOST]
        ),
        coverage_unchanged=c_counts[CoverageChangeKind.UNCHANGED],
        coverage_unavailable=c_counts[CoverageChangeKind.UNAVAILABLE],
    )


@dataclass(frozen=True)
class VerificationDiffReport:
    """Immutable deterministic comparison report between two verification runs."""

    identity: RunComparisonIdentity
    verdict_diffs: tuple[RequirementVerdictDiff, ...]
    strength_diffs: tuple[AssertionStrengthDiff, ...]
    coverage_diffs: tuple[RequirementCoverageDiff, ...]
    sidecars_available: bool = True
    coverage_available: bool = True
    inventories_comparable: bool = True
    duplicate_ids: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    schema_version: str = VERIFICATION_DIFF_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != VERIFICATION_DIFF_SCHEMA_VERSION:
            raise ValueError(f"Unsupported verification diff schema_version {self.schema_version!r}.")
        if not isinstance(self.identity, RunComparisonIdentity):
            raise ValueError("identity must be a RunComparisonIdentity.")
        object.__setattr__(
            self,
            "verdict_diffs",
            tuple(sorted(self.verdict_diffs, key=lambda d: d.requirement_id)),
        )
        object.__setattr__(
            self,
            "strength_diffs",
            tuple(sorted(self.strength_diffs, key=lambda d: (d.requirement_id, d.assertion_id))),
        )
        object.__setattr__(
            self,
            "coverage_diffs",
            tuple(sorted(self.coverage_diffs, key=lambda d: d.requirement_id)),
        )
        object.__setattr__(self, "duplicate_ids", tuple(sorted(set(self.duplicate_ids))))
        object.__setattr__(self, "warnings", tuple(self.warnings))

    @property
    def summary(self) -> VerificationDiffSummary:
        return compute_diff_summary(self.verdict_diffs, self.strength_diffs, self.coverage_diffs)

    def _canonical_body(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "identity": self.identity.to_dict(),
            "verdict_diffs": [d.to_dict() for d in self.verdict_diffs],
            "strength_diffs": [d.to_dict() for d in self.strength_diffs],
            "coverage_diffs": [d.to_dict() for d in self.coverage_diffs],
            "summary": self.summary.to_dict(),
            "sidecars_available": self.sidecars_available,
            "coverage_available": self.coverage_available,
            "inventories_comparable": self.inventories_comparable,
            "duplicate_ids": list(self.duplicate_ids),
            "warnings": list(self.warnings),
        }

    def content_sha256(self) -> str:
        return _canonical_sha256(self._canonical_body())

    def to_dict(self) -> dict[str, Any]:
        body = self._canonical_body()
        body["content_sha256"] = self.content_sha256()
        return body


def serialize_verification_diff(report: VerificationDiffReport) -> dict[str, Any]:
    return report.to_dict()


def deserialize_verification_diff(payload: Mapping[str, Any]) -> VerificationDiffReport:
    if not isinstance(payload, Mapping):
        raise ValueError("Verification diff payload must be a mapping.")
    unknown = set(payload.keys()) - _DIFF_TOP_KEYS
    if unknown:
        raise ValueError(f"Unknown field(s) in verification diff: {sorted(unknown)}.")

    raw_id = payload.get("identity")
    if not isinstance(raw_id, Mapping):
        raise ValueError("identity must be a mapping.")
    identity = RunComparisonIdentity(
        baseline_run_id=raw_id.get("baseline_run_id", ""),
        candidate_run_id=raw_id.get("candidate_run_id", ""),
        spec_id=raw_id.get("spec_id"),
        baseline_spec_id=raw_id.get("baseline_spec_id"),
        candidate_spec_id=raw_id.get("candidate_spec_id"),
        baseline_spec_hashes=raw_id.get("baseline_spec_hashes"),
        candidate_spec_hashes=raw_id.get("candidate_spec_hashes"),
    )

    v_diffs = tuple(
        RequirementVerdictDiff(
            requirement_id=d["requirement_id"],
            baseline_verdict=OracleVerdictKind(d["baseline_verdict"]) if d["baseline_verdict"] else None,
            candidate_verdict=OracleVerdictKind(d["candidate_verdict"]) if d["candidate_verdict"] else None,
            transition=VerdictTransitionKind(d["transition"]),
            note=d.get("note", ""),
        )
        for d in payload.get("verdict_diffs", ())
    )
    s_diffs = tuple(
        AssertionStrengthDiff(
            assertion_id=d["assertion_id"],
            requirement_id=d["requirement_id"],
            baseline_strength=AssertionStrength(d["baseline_strength"]) if d["baseline_strength"] else None,
            candidate_strength=AssertionStrength(d["candidate_strength"]) if d["candidate_strength"] else None,
            transition=StrengthTransitionKind(d["transition"]),
            note=d.get("note", ""),
        )
        for d in payload.get("strength_diffs", ())
    )
    c_diffs = tuple(
        RequirementCoverageDiff(
            requirement_id=d["requirement_id"],
            baseline_status=CoverageStatus(d["baseline_status"]) if d["baseline_status"] else None,
            candidate_status=CoverageStatus(d["candidate_status"]) if d["candidate_status"] else None,
            baseline_sufficiency=(
                EvidenceSufficiency(d["baseline_sufficiency"]) if d["baseline_sufficiency"] else None
            ),
            candidate_sufficiency=(
                EvidenceSufficiency(d["candidate_sufficiency"]) if d["candidate_sufficiency"] else None
            ),
            change=CoverageChangeKind(d["change"]),
            note=d.get("note", ""),
        )
        for d in payload.get("coverage_diffs", ())
    )

    report = VerificationDiffReport(
        identity=identity,
        verdict_diffs=v_diffs,
        strength_diffs=s_diffs,
        coverage_diffs=c_diffs,
        sidecars_available=bool(payload.get("sidecars_available", True)),
        coverage_available=bool(payload.get("coverage_available", True)),
        inventories_comparable=bool(payload.get("inventories_comparable", True)),
        duplicate_ids=tuple(payload.get("duplicate_ids", ())),
        warnings=tuple(payload.get("warnings", ())),
        schema_version=payload.get("schema_version", ""),
    )

    stored_sha = _req_sha256("content_sha256", payload.get("content_sha256"))
    if report.content_sha256() != stored_sha:
        raise ValueError("Verification diff content_sha256 mismatch (corrupted or tampered).")
    return report
