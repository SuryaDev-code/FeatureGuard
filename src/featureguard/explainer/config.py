"""Immutable resource and safety limits for the M7.5B Result Explainer."""

from dataclasses import dataclass


def _require_positive_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    return value


def _require_bounded_retries(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 1):
        raise ValueError(f"{name} must be 0 or 1.")
    return value


@dataclass(frozen=True)
class ExplainerLimits:
    """Bounded resource limits for read-only verification result explanation."""

    max_requirements: int = 32
    max_evidence_items_per_requirement: int = 16
    max_text_chars_per_item: int = 240
    max_input_chars: int = 24_000
    max_prompt_chars: int = 32_000
    max_response_bytes: int = 256 * 1024
    max_retries: int = 1

    def __post_init__(self) -> None:
        _require_positive_int("max_requirements", self.max_requirements)
        _require_positive_int(
            "max_evidence_items_per_requirement", self.max_evidence_items_per_requirement
        )
        _require_positive_int("max_text_chars_per_item", self.max_text_chars_per_item)
        _require_positive_int("max_input_chars", self.max_input_chars)
        _require_positive_int("max_prompt_chars", self.max_prompt_chars)
        _require_positive_int("max_response_bytes", self.max_response_bytes)
        _require_bounded_retries("max_retries", self.max_retries)
