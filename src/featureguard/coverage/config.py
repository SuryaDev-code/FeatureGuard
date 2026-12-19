"""Configuration and bounded resource limits for FeatureGuard M18 Coverage."""

from __future__ import annotations

from dataclasses import dataclass


def _require_positive_int(name: str, value: object, *, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must not exceed {maximum}.")
    return value


@dataclass(frozen=True)
class CoverageLimits:
    """Bounded resource limits for M18 coverage analysis and serialization."""

    max_claims: int = 500
    max_requirements: int = 200
    max_scenarios: int = 500
    max_gaps: int = 500
    max_redundancies: int = 500
    max_evidence_refs: int = 100
    max_summary_len: int = 1_000
    max_json_bytes: int = 4 * 1024 * 1024
    max_report_chars: int = 512_000

    def __post_init__(self) -> None:
        _require_positive_int("max_claims", self.max_claims, maximum=10_000)
        _require_positive_int("max_requirements", self.max_requirements, maximum=5_000)
        _require_positive_int("max_scenarios", self.max_scenarios, maximum=10_000)
        _require_positive_int("max_gaps", self.max_gaps, maximum=10_000)
        _require_positive_int("max_redundancies", self.max_redundancies, maximum=10_000)
        _require_positive_int("max_evidence_refs", self.max_evidence_refs, maximum=5_000)
        _require_positive_int("max_summary_len", self.max_summary_len, maximum=10_000)
        _require_positive_int("max_json_bytes", self.max_json_bytes, maximum=32 * 1024 * 1024)
        _require_positive_int("max_report_chars", self.max_report_chars, maximum=4 * 1024 * 1024)


@dataclass(frozen=True)
class SufficiencyThresholds:
    """Configurable thresholds for M18 evidence-sufficiency classification.

    Defaults avoid penalizing simple read-only requirements that have no
    state mutations or negative preconditions.
    """

    require_non_weak_for_mutations: bool = True
    require_non_weak_for_values: bool = True
    require_negative_cases_when_specified: bool = True
    require_boundary_cases_when_specified: bool = True
    min_assertions_per_authoritative_claim: int = 1

    def __post_init__(self) -> None:
        for flag_name in (
            "require_non_weak_for_mutations",
            "require_non_weak_for_values",
            "require_negative_cases_when_specified",
            "require_boundary_cases_when_specified",
        ):
            if not isinstance(getattr(self, flag_name), bool):
                raise ValueError(f"{flag_name} must be a boolean.")
        _require_positive_int(
            "min_assertions_per_authoritative_claim",
            self.min_assertions_per_authoritative_claim,
            maximum=50,
        )
