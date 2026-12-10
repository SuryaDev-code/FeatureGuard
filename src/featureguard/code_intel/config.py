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
