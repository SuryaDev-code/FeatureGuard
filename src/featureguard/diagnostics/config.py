"""Bounded configuration limits for FeatureGuard M11 Intelligent Failure Diagnostics."""

from __future__ import annotations

from dataclasses import dataclass

_MAX_FAILURE_CASES_CAP = 10_000
_MAX_CANDIDATES_PER_REQ_CAP = 1_000
_MAX_WORKFLOW_STEPS_CAP = 500
_MAX_LOCALIZATION_DEPTH_CAP = 16
_MAX_ASSERTIONS_PER_CASE_CAP = 10_000
_MAX_DIAGNOSTICS_CAP = 10_000
_MAX_CITATION_CHARS_CAP = 4_096


def _require_bounded_positive_int(name: str, value: int, upper: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {type(value).__name__}.")
    if value <= 0 or value > upper:
        raise ValueError(f"{name} must be between 1 and {upper}, got {value}.")


@dataclass(frozen=True)
class DiagnosticLimits:
    """Immutable resource bounds for M11 diagnostic capture and analysis."""

    max_failure_cases: int = 100
    max_candidates_per_req: int = 16
    max_workflow_steps: int = 20
    max_localization_depth: int = 2
    max_assertions_per_case: int = 128
    max_diagnostics: int = 500
    max_citation_chars: int = 300

    def __post_init__(self) -> None:
        _require_bounded_positive_int("max_failure_cases", self.max_failure_cases, _MAX_FAILURE_CASES_CAP)
        _require_bounded_positive_int(
            "max_candidates_per_req", self.max_candidates_per_req, _MAX_CANDIDATES_PER_REQ_CAP
        )
        _require_bounded_positive_int("max_workflow_steps", self.max_workflow_steps, _MAX_WORKFLOW_STEPS_CAP)
        _require_bounded_positive_int(
            "max_localization_depth", self.max_localization_depth, _MAX_LOCALIZATION_DEPTH_CAP
        )
        _require_bounded_positive_int(
            "max_assertions_per_case", self.max_assertions_per_case, _MAX_ASSERTIONS_PER_CASE_CAP
        )
        _require_bounded_positive_int("max_diagnostics", self.max_diagnostics, _MAX_DIAGNOSTICS_CAP)
        _require_bounded_positive_int("max_citation_chars", self.max_citation_chars, _MAX_CITATION_CHARS_CAP)
