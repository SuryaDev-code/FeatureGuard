"""Immutable input and extraction limits for Requirement Intelligence (M7.2)."""

from dataclasses import dataclass


def _require_positive_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    return value


@dataclass(frozen=True)
class RequirementAnalysisLimits:
    """Deterministic resource and safety bounds for AI requirement interpretation."""

    max_input_chars: int = 100_000
    max_sections: int = 32
    max_section_chars: int = 16_000
    max_prompt_chars: int = 24_000
    max_requirements_per_section: int = 32
    max_claims_per_field: int = 16
    max_ambiguities_per_requirement: int = 16
    max_invariants_per_section: int = 16

    def __post_init__(self) -> None:
        _require_positive_int("max_input_chars", self.max_input_chars)
        _require_positive_int("max_sections", self.max_sections)
        _require_positive_int("max_section_chars", self.max_section_chars)
        _require_positive_int("max_prompt_chars", self.max_prompt_chars)
        _require_positive_int(
            "max_requirements_per_section", self.max_requirements_per_section
        )
        _require_positive_int("max_claims_per_field", self.max_claims_per_field)
        _require_positive_int(
            "max_ambiguities_per_requirement", self.max_ambiguities_per_requirement
        )
        _require_positive_int(
            "max_invariants_per_section", self.max_invariants_per_section
        )
