"""Configuration and resource bounds for FeatureGuard M16 Knowledge Engine."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import os
from pathlib import Path


def _require_positive_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    return value


@dataclass(frozen=True)
class KnowledgeLimits:
    """Bounded limits for M16 Experience & Knowledge Engine persistence/retrieval."""

    max_title_len: int = 200
    max_summary_len: int = 2_000
    max_tags: int = 32
    max_checks: int = 32
    max_limitations: int = 32
    max_sources: int = 32
    max_relationships: int = 32
    max_retrieval_results: int = 50
    max_json_bytes: int = 2 * 1024 * 1024

    def __post_init__(self) -> None:
        _require_positive_int("max_title_len", self.max_title_len)
        _require_positive_int("max_summary_len", self.max_summary_len)
        _require_positive_int("max_tags", self.max_tags)
        _require_positive_int("max_checks", self.max_checks)
        _require_positive_int("max_limitations", self.max_limitations)
        _require_positive_int("max_sources", self.max_sources)
        _require_positive_int("max_relationships", self.max_relationships)
        _require_positive_int("max_retrieval_results", self.max_retrieval_results)
        _require_positive_int("max_json_bytes", self.max_json_bytes)


def default_shared_knowledge_dir(env: Mapping[str, str] | None = None) -> Path:
    """Return the platform-appropriate opt-in Shared Knowledge Base directory."""
    source = os.environ if env is None else env
    override = source.get("FEATUREGUARD_KNOWLEDGE_DIR")
    if override and override.strip():
        return Path(override.strip())
    if os.name == "nt":
        base = source.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "FeatureGuard" / "knowledge"
    xdg = source.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(xdg) / "featureguard" / "knowledge"
