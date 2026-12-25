"""Configuration and bounded resource limits for FeatureGuard M20 Contracts."""

from __future__ import annotations

from dataclasses import dataclass


def _req_pos_int(name: str, value: object, *, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    if value > maximum:
        raise ValueError(f"{name} must not exceed {maximum}.")
    return value


@dataclass(frozen=True)
class ContractLimits:
    """Conservative resource limits for OpenAPI parsing, normalization & serialization."""

    max_document_bytes: int = 4 * 1024 * 1024
    max_operations: int = 500
    max_schemas: int = 500
    max_properties_per_schema: int = 200
    max_parameters_per_operation: int = 100
    max_responses_per_operation: int = 50
    max_nesting_depth: int = 20
    max_ref_depth: int = 16
    max_enum_values: int = 200
    max_issues: int = 500
    max_yaml_aliases: int = 64
    max_yaml_nodes: int = 10_000

    def __post_init__(self) -> None:
        _req_pos_int("max_document_bytes", self.max_document_bytes, maximum=32 * 1024 * 1024)
        _req_pos_int("max_operations", self.max_operations, maximum=5_000)
        _req_pos_int("max_schemas", self.max_schemas, maximum=5_000)
        _req_pos_int("max_properties_per_schema", self.max_properties_per_schema, maximum=2_000)
        _req_pos_int("max_parameters_per_operation", self.max_parameters_per_operation, maximum=500)
        _req_pos_int("max_responses_per_operation", self.max_responses_per_operation, maximum=200)
        _req_pos_int("max_nesting_depth", self.max_nesting_depth, maximum=64)
        _req_pos_int("max_ref_depth", self.max_ref_depth, maximum=64)
        _req_pos_int("max_enum_values", self.max_enum_values, maximum=2_000)
        _req_pos_int("max_issues", self.max_issues, maximum=5_000)
        _req_pos_int("max_yaml_aliases", self.max_yaml_aliases, maximum=512)
        _req_pos_int("max_yaml_nodes", self.max_yaml_nodes, maximum=500_000)
