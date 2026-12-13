"""Immutable domain models for FeatureGuard project workspaces and config (M8.1).

Artifact authority classification:
- ``requirements``: Authoritative M3 source text, specs, and clarifications.
- ``models``: Derived candidate StateModels (authoritative only after M7.3 approval).
- ``approvals``: Authoritative human-signed ModelApprovalRecords.
- ``bindings``: User-configured ActionBindings and InitialStateSetup (no plaintext secrets).
- ``runs``: Verification run history records (authoritative M4 report + metadata).
- ``reports``: Exported sanitized reports (derived/explanatory output).
- ``artifacts``: Advisory M5 code-intel or auxiliary artifacts.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
import re
from types import MappingProxyType

from featureguard.config import LogLevel
from featureguard.explainer.config import ExplainerLimits
from featureguard.project.errors import ProjectConfigError, ProjectValidationError
from featureguard.runner.config import RunnerLimits
from featureguard.stateflow.config import StateFlowLimits


PROJECT_SCHEMA_VERSION = "1.0"
FEATUREGUARD_COMPAT_VERSION = "0.1.0"
PROJECT_MANIFEST_FILENAME = "featureguard.json"

_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")


class ArtifactCategory(StrEnum):
    """Supported project subdirectories with isolated artifact namespaces."""

    REQUIREMENTS = "requirements"
    MODELS = "models"
    APPROVALS = "approvals"
    BINDINGS = "bindings"
    RUNS = "runs"
    REPORTS = "reports"
    ARTIFACTS = "artifacts"


REQUIRED_PROJECT_DIRS: tuple[str, ...] = tuple(cat.value for cat in ArtifactCategory)


def _require_non_empty_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProjectValidationError(f"{name} must be a non-empty string.")
    return value.strip()


@dataclass(frozen=True)
class ProjectMetadata:
    """Immutable identity and compatibility metadata for a FeatureGuard project."""

    project_id: str
    project_name: str
    schema_version: str = PROJECT_SCHEMA_VERSION
    featureguard_version: str = FEATUREGUARD_COMPAT_VERSION
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        pid = _require_non_empty_str("project_id", self.project_id)
        if not _PROJECT_ID_RE.match(pid):
            raise ProjectValidationError(
                f"Invalid project_id {pid!r}: expected 2-64 alphanumeric/._- characters."
            )
        pname = _require_non_empty_str("project_name", self.project_name)
        sver = _require_non_empty_str("schema_version", self.schema_version)
        fver = _require_non_empty_str("featureguard_version", self.featureguard_version)
        if not isinstance(self.created_at, datetime):
            raise ProjectValidationError("created_at must be a datetime.")
        object.__setattr__(self, "project_id", pid)
        object.__setattr__(self, "project_name", pname)
        object.__setattr__(self, "schema_version", sver)
        object.__setattr__(self, "featureguard_version", fver)


@dataclass(frozen=True)
class GlobalUserConfig:
    """Immutable user-level defaults (never stores plaintext API keys or credentials)."""

    default_provider: str = "ollama"
    default_model: str = "qwen2.5-coder:7b"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_timeout_s: float = 30.0
    log_level: LogLevel = LogLevel.INFO
    default_reports_dir: str = "reports"
    secret_env_refs: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not isinstance(self.default_provider, str) or self.default_provider.strip().lower() != "ollama":
            raise ProjectConfigError("Only local 'ollama' provider is supported in M8.")
        object.__setattr__(self, "default_provider", "ollama")
        if not isinstance(self.default_model, str) or not self.default_model.strip():
            raise ProjectConfigError("default_model must be a non-empty string.")
        object.__setattr__(self, "default_model", self.default_model.strip())
        if not isinstance(self.log_level, LogLevel):
            raise ProjectConfigError("log_level must be a LogLevel.")
        if not isinstance(self.default_reports_dir, str) or not self.default_reports_dir.strip():
            raise ProjectConfigError("default_reports_dir must be a non-empty string.")
        if not isinstance(self.secret_env_refs, Mapping):
            raise ProjectConfigError("secret_env_refs must be a mapping.")
        frozen_refs: dict[str, str] = {}
        for k, v in self.secret_env_refs.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
                raise ProjectConfigError("secret_env_refs keys and env var names must be non-empty strings.")
            frozen_refs[k.strip()] = v.strip()
        object.__setattr__(self, "secret_env_refs", MappingProxyType(frozen_refs))


@dataclass(frozen=True)
class ProjectConfig:
    """Immutable project-level configuration persisted in featureguard.json (no secrets)."""

    project_name: str
    default_provider: str | None = None
    default_model: str | None = None
    target_base_url: str | None = None
    allow_private_network: bool = False
    allow_loopback: bool = True
    runner_limits: RunnerLimits = field(default_factory=RunnerLimits)
    stateflow_limits: StateFlowLimits = field(default_factory=StateFlowLimits)
    explainer_limits: ExplainerLimits = field(default_factory=ExplainerLimits)
    enable_explanation_default: bool = False
    report_dir: str = "reports"
    log_level: LogLevel | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.project_name, str) or not self.project_name.strip():
            raise ProjectConfigError("project_name must be a non-empty string.")
        object.__setattr__(self, "project_name", self.project_name.strip())
        if self.default_provider is not None:
            if not isinstance(self.default_provider, str) or self.default_provider.strip().lower() != "ollama":
                raise ProjectConfigError("Only local 'ollama' provider is supported in M8.")
            object.__setattr__(self, "default_provider", "ollama")
        if self.default_model is not None:
            if not isinstance(self.default_model, str) or not self.default_model.strip():
                raise ProjectConfigError("default_model must be a non-empty string when set.")
            object.__setattr__(self, "default_model", self.default_model.strip())
        if not isinstance(self.allow_private_network, bool):
            raise ProjectConfigError("allow_private_network must be a boolean.")
        if not isinstance(self.allow_loopback, bool):
            raise ProjectConfigError("allow_loopback must be a boolean.")
        if not isinstance(self.runner_limits, RunnerLimits):
            raise ProjectConfigError("runner_limits must be a RunnerLimits instance.")
        if not isinstance(self.stateflow_limits, StateFlowLimits):
            raise ProjectConfigError("stateflow_limits must be a StateFlowLimits instance.")
        if not isinstance(self.explainer_limits, ExplainerLimits):
            raise ProjectConfigError("explainer_limits must be an ExplainerLimits instance.")
        if not isinstance(self.enable_explanation_default, bool):
            raise ProjectConfigError("enable_explanation_default must be a boolean.")
        if not isinstance(self.report_dir, str) or not self.report_dir.strip():
            raise ProjectConfigError("report_dir must be a non-empty string.")
        if self.log_level is not None and not isinstance(self.log_level, LogLevel):
            raise ProjectConfigError("log_level must be a LogLevel or None.")


@dataclass(frozen=True)
class ResolvedProjectConfig:
    """Effective configuration after applying Env -> Global -> Project precedence."""

    project_name: str
    provider: str
    model: str
    ollama_base_url: str
    ollama_timeout_s: float
    target_base_url: str | None
    allow_private_network: bool
    allow_loopback: bool
    runner_limits: RunnerLimits
    stateflow_limits: StateFlowLimits
    explainer_limits: ExplainerLimits
    enable_explanation_default: bool
    report_dir: str
    log_level: LogLevel
    secret_env_refs: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )


@dataclass(frozen=True)
class ProjectValidationIssue:
    """Structured diagnostic produced by project validation."""

    code: str
    severity: str
    path: str
    message: str


@dataclass(frozen=True)
class ProjectValidationResult:
    """Deterministic validation result for a FeatureGuard project directory."""

    is_valid: bool
    project_id: str | None = None
    schema_version: str | None = None
    issues: tuple[ProjectValidationIssue, ...] = ()


@dataclass(frozen=True)
class ProjectHandle:
    """Immutable handle to a validated, opened FeatureGuard project."""

    root_path: Path
    metadata: ProjectMetadata
    config: ProjectConfig
    resolved_config: ResolvedProjectConfig


@dataclass(frozen=True)
class ProjectInfo:
    """Secret-safe summary of a FeatureGuard project."""

    project_id: str
    project_name: str
    root_path: str
    schema_version: str
    featureguard_version: str
    created_at: datetime
    provider: str
    model: str
    target_base_url: str | None
    report_dir: str


@dataclass(frozen=True)
class ArtifactInfo:
    """Metadata for a persisted JSON artifact inside a project category."""

    category: ArtifactCategory
    name: str
    relative_path: str
    size_bytes: int
