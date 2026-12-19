"""Immutable configuration limits for FeatureGuard static Code Intelligence."""

from dataclasses import dataclass


_DEFAULT_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "build",
        "dist",
        ".tox",
        ".eggs",
    }
)


def _require_positive_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    return value


def _require_non_negative_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer.")
    return value


@dataclass(frozen=True)
class ScannerLimits:
    """Resource and safety limits for static codebase scanning and AST traversal."""

    max_files: int = 500
    max_file_bytes: int = 256 * 1024
    max_total_bytes: int = 8 * 1024 * 1024
    max_depth: int = 12
    max_ast_nodes: int = 20_000
    max_ast_depth: int = 128
    max_format_chars: int = 200
    max_excerpt_chars: int = 300
    ignored_dirs: frozenset[str] = _DEFAULT_IGNORED_DIRS

    def __post_init__(self) -> None:
        _require_positive_int("max_files", self.max_files)
        _require_positive_int("max_file_bytes", self.max_file_bytes)
        _require_positive_int("max_total_bytes", self.max_total_bytes)
        _require_non_negative_int("max_depth", self.max_depth)
        _require_positive_int("max_ast_nodes", self.max_ast_nodes)
        _require_positive_int("max_ast_depth", self.max_ast_depth)
        _require_positive_int("max_format_chars", self.max_format_chars)
        _require_positive_int("max_excerpt_chars", self.max_excerpt_chars)

        if not isinstance(self.ignored_dirs, frozenset):
            raise ValueError("ignored_dirs must be a frozenset of directory names.")
        for entry in self.ignored_dirs:
            if not isinstance(entry, str) or not entry.strip():
                raise ValueError("ignored_dirs entries must be non-empty strings.")


@dataclass(frozen=True)
class IndexLimits:
    """Bounded resource limits for deterministic M10.2 codebase indexing."""

    max_symbols: int = 10_000
    max_routes: int = 2_000
    max_diagnostics: int = 2_000
    max_scope_depth: int = 32

    def __post_init__(self) -> None:
        _require_positive_int("max_symbols", self.max_symbols)
        _require_positive_int("max_routes", self.max_routes)
        _require_positive_int("max_diagnostics", self.max_diagnostics)
        _require_positive_int("max_scope_depth", self.max_scope_depth)


@dataclass(frozen=True)
class CallGraphLimits:
    """Bounded resource limits for deterministic M10.3 call graph analysis."""

    max_nodes: int = 10_000
    max_edges: int = 25_000
    max_call_sites_per_module: int = 2_000
    max_resolution_candidates: int = 32
    max_resolution_depth: int = 16
    max_diagnostics: int = 2_000

    def __post_init__(self) -> None:
        _require_positive_int("max_nodes", self.max_nodes)
        _require_positive_int("max_edges", self.max_edges)
        _require_positive_int("max_call_sites_per_module", self.max_call_sites_per_module)
        _require_positive_int("max_resolution_candidates", self.max_resolution_candidates)
        _require_positive_int("max_resolution_depth", self.max_resolution_depth)
        _require_positive_int("max_diagnostics", self.max_diagnostics)


@dataclass(frozen=True)
class DataFlowLimits:
    """Bounded resource limits for deterministic M10.4 data-flow analysis."""

    max_nodes: int = 15_000
    max_edges: int = 30_000
    max_expressions_per_function: int = 500
    max_function_nodes: int = 2_000
    max_propagation_depth: int = 8
    max_candidate_relationships: int = 32
    max_diagnostics: int = 2_000

    def __post_init__(self) -> None:
        _require_positive_int("max_nodes", self.max_nodes)
        _require_positive_int("max_edges", self.max_edges)
        _require_positive_int("max_expressions_per_function", self.max_expressions_per_function)
        _require_positive_int("max_function_nodes", self.max_function_nodes)
        _require_positive_int("max_propagation_depth", self.max_propagation_depth)
        _require_positive_int("max_candidate_relationships", self.max_candidate_relationships)
        _require_positive_int("max_diagnostics", self.max_diagnostics)


@dataclass(frozen=True)
class ExecutionPathLimits:
    """Bounded resource limits for deterministic M10.5 execution-path analysis."""

    max_nodes: int = 15_000
    max_edges: int = 30_000
    max_paths_per_entry: int = 32
    max_branch_depth: int = 12
    max_loop_iterations: int = 1
    max_interprocedural_depth: int = 4
    max_function_expansions: int = 16
    max_diagnostics: int = 2_000

    def __post_init__(self) -> None:
        _require_positive_int("max_nodes", self.max_nodes)
        _require_positive_int("max_edges", self.max_edges)
        _require_positive_int("max_paths_per_entry", self.max_paths_per_entry)
        _require_positive_int("max_branch_depth", self.max_branch_depth)
        _require_positive_int("max_loop_iterations", self.max_loop_iterations)
        _require_positive_int("max_interprocedural_depth", self.max_interprocedural_depth)
        _require_positive_int("max_function_expansions", self.max_function_expansions)
        _require_positive_int("max_diagnostics", self.max_diagnostics)


@dataclass(frozen=True)
class EvidenceMappingLimits:
    """Bounded resource limits for deterministic M10.6 evidence mapping."""

    max_requirements: int = 500
    max_claims_per_requirement: int = 64
    max_candidates_per_claim: int = 16
    max_evidence_items_per_claim: int = 32
    max_expansion_depth: int = 2
    max_related_elements: int = 64
    max_diagnostics: int = 2_000

    def __post_init__(self) -> None:
        _require_positive_int("max_requirements", self.max_requirements)
        _require_positive_int("max_claims_per_requirement", self.max_claims_per_requirement)
        _require_positive_int("max_candidates_per_claim", self.max_candidates_per_claim)
        _require_positive_int("max_evidence_items_per_claim", self.max_evidence_items_per_claim)
        _require_positive_int("max_expansion_depth", self.max_expansion_depth)
        _require_positive_int("max_related_elements", self.max_related_elements)
        _require_positive_int("max_diagnostics", self.max_diagnostics)
