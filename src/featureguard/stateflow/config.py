"""Immutable resource and safety limits for FeatureGuard StateFlow Intelligence (M6)."""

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
class StateFlowLimits:
    """Bounded resource limits for state modeling, scenario generation, and JSON values."""

    max_transitions_per_scenario: int = 8
    max_scenarios: int = 25
    max_entities: int = 32
    max_state_variables: int = 128
    max_transitions: int = 64
    max_dependencies: int = 256
    max_graph_depth: int = 5
    max_variants_per_requirement: int = 4
    max_json_depth: int = 16
    max_json_collection_size: int = 256
    max_enrichment_prompt_chars: int = 32_000
    max_enrichment_retries: int = 1

    def __post_init__(self) -> None:
        _require_positive_int(
            "max_transitions_per_scenario", self.max_transitions_per_scenario
        )
        _require_positive_int("max_scenarios", self.max_scenarios)
        _require_positive_int("max_entities", self.max_entities)
        _require_positive_int("max_state_variables", self.max_state_variables)
        _require_positive_int("max_transitions", self.max_transitions)
        _require_positive_int("max_dependencies", self.max_dependencies)
        _require_positive_int("max_graph_depth", self.max_graph_depth)
        _require_positive_int(
            "max_variants_per_requirement", self.max_variants_per_requirement
        )
        _require_positive_int("max_json_depth", self.max_json_depth)
        _require_positive_int("max_json_collection_size", self.max_json_collection_size)
        _require_positive_int(
            "max_enrichment_prompt_chars", self.max_enrichment_prompt_chars
        )
        _require_bounded_retries("max_enrichment_retries", self.max_enrichment_retries)
