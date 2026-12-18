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
import hashlib
import json
from pathlib import Path
import re
from types import MappingProxyType

from featureguard.config import LogLevel
from featureguard.explainer.config import ExplainerLimits
from featureguard.project.errors import ProjectConfigError, ProjectValidationError
from featureguard.runner.config import RunnerLimits
from featureguard.runner.secrets import MalformedSecretReferenceError, SecretReference
from featureguard.safety import TargetURLValidationError, validate_target_url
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


_CANDIDATE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def compute_candidate_fingerprint(
    *,
    candidate_name: str,
    description: str,
    target_base_url: str | None,
    allow_loopback: bool,
    allow_private_network: bool,
    spec_name: str | None,
    env_refs: Mapping[str, str],
    non_secret_env_refs: tuple[str, ...],
    schema_version: str,
) -> str:
    """Compute a deterministic SHA-256 fingerprint over CandidateConfig (never includes secret values)."""
    payload = {
        "allow_loopback": allow_loopback,
        "allow_private_network": allow_private_network,
        "candidate_name": candidate_name,
        "description": description,
        "env_refs": {k: env_refs[k] for k in sorted(env_refs)},
        "non_secret_env_refs": sorted(non_secret_env_refs),
        "schema_version": schema_version,
        "spec_name": spec_name,
        "target_base_url": target_base_url,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class CandidateConfig:
    """Immutable, secret-free configuration profile for an assessed candidate application."""

    candidate_name: str
    description: str = ""
    target_base_url: str | None = None
    allow_loopback: bool = True
    allow_private_network: bool = False
    spec_name: str | None = None
    env_refs: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    non_secret_env_refs: tuple[str, ...] = ()
    schema_version: str = PROJECT_SCHEMA_VERSION
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    config_fingerprint: str = ""

    def __post_init__(self) -> None:
        name = _require_non_empty_str("candidate_name", self.candidate_name)
        if (
            "/" in name
            or "\\" in name
            or ".." in name
            or name.endswith(".json")
            or not _CANDIDATE_NAME_RE.match(name)
        ):
            raise ProjectValidationError(
                f"Invalid candidate_name {name!r}: expected 1-128 alphanumeric/._- characters without '.json' or path separators."
            )
        object.__setattr__(self, "candidate_name", name)

        if not isinstance(self.description, str):
            raise ProjectValidationError("description must be a string.")
        if not isinstance(self.allow_loopback, bool):
            raise ProjectValidationError("allow_loopback must be a boolean.")
        if not isinstance(self.allow_private_network, bool):
            raise ProjectValidationError("allow_private_network must be a boolean.")

        norm_url: str | None = None
        if self.target_base_url is not None:
            raw_url = _require_non_empty_str("target_base_url", self.target_base_url)
            try:
                norm_url = validate_target_url(
                    raw_url,
                    allow_private_network=self.allow_private_network,
                    allow_loopback=self.allow_loopback,
                )
            except TargetURLValidationError as exc:
                raise ProjectConfigError(f"Invalid candidate target_base_url: {exc}") from exc
        object.__setattr__(self, "target_base_url", norm_url)

        norm_spec: str | None = None
        if self.spec_name is not None:
            norm_spec = _require_non_empty_str("spec_name", self.spec_name)
            if "/" in norm_spec or "\\" in norm_spec or ".." in norm_spec or not _CANDIDATE_NAME_RE.match(norm_spec):
                raise ProjectValidationError(f"Invalid spec_name {norm_spec!r}.")
        object.__setattr__(self, "spec_name", norm_spec)

        if not isinstance(self.env_refs, Mapping):
            raise ProjectConfigError("env_refs must be a mapping.")
        frozen_refs: dict[str, str] = {}
        for k, v in self.env_refs.items():
            if not isinstance(k, str) or not _ENV_KEY_RE.match(k):
                raise ProjectConfigError(f"Invalid env_refs placeholder key {k!r}.")
            if not isinstance(v, str):
                raise ProjectConfigError(f"env_refs[{k!r}] must be a string 'env:VAR_NAME'.")
            try:
                SecretReference.parse(v)
            except MalformedSecretReferenceError as exc:
                raise ProjectConfigError(str(exc)) from exc
            frozen_refs[k] = v
        object.__setattr__(self, "env_refs", MappingProxyType(frozen_refs))

        if not isinstance(self.non_secret_env_refs, (tuple, list)):
            raise ProjectConfigError("non_secret_env_refs must be a tuple or list of strings.")
        non_sec_set: set[str] = set()
        for item in self.non_secret_env_refs:
            cleaned_item = _require_non_empty_str("non_secret_env_refs item", item)
            if cleaned_item not in frozen_refs and not cleaned_item.startswith("env:"):
                raise ProjectConfigError(
                    f"non_secret_env_refs entry {cleaned_item!r} must be a key in env_refs or an 'env:' reference."
                )
            if cleaned_item.startswith("env:"):
                SecretReference.parse(cleaned_item, is_secret=False)
            non_sec_set.add(cleaned_item)
        norm_non_sec = tuple(sorted(non_sec_set))
        object.__setattr__(self, "non_secret_env_refs", norm_non_sec)

        if self.schema_version != PROJECT_SCHEMA_VERSION:
            raise ProjectConfigError(
                f"Unsupported CandidateConfig schema_version {self.schema_version!r}."
            )
        if not isinstance(self.created_at, datetime) or not isinstance(self.updated_at, datetime):
            raise ProjectValidationError("created_at and updated_at must be datetime instances.")

        expected_fp = compute_candidate_fingerprint(
            candidate_name=name,
            description=self.description,
            target_base_url=norm_url,
            allow_loopback=self.allow_loopback,
            allow_private_network=self.allow_private_network,
            spec_name=norm_spec,
            env_refs=frozen_refs,
            non_secret_env_refs=norm_non_sec,
            schema_version=self.schema_version,
        )
        if self.config_fingerprint:
            if self.config_fingerprint != expected_fp:
                raise ProjectValidationError(
                    "CandidateConfig config_fingerprint does not match configuration contents."
                )
        else:
            object.__setattr__(self, "config_fingerprint", expected_fp)
