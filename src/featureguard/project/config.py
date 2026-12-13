"""Global and project configuration parsing, validation, and precedence (M8.1)."""

from collections.abc import Mapping
from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr, ValidationError

from featureguard.config import LogLevel, Settings
from featureguard.explainer.config import ExplainerLimits
from featureguard.llm.config import LLMConfig
from featureguard.project.errors import ProjectConfigError
from featureguard.project.models import (
    FEATUREGUARD_COMPAT_VERSION,
    PROJECT_SCHEMA_VERSION,
    GlobalUserConfig,
    ProjectConfig,
    ProjectMetadata,
    ResolvedProjectConfig,
)
from featureguard.runner.config import RunnerLimits
from featureguard.safety import TargetURLValidationError, validate_target_url
from featureguard.stateflow.config import StateFlowLimits


_FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "password",
        "passwd",
        "private_key",
        "authorization",
        "credentials",
        "bearer",
    }
)


def _reject_secret_keys(obj: object, context: str) -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if isinstance(k, str) and k.strip().lower() in _FORBIDDEN_SECRET_KEYS:
                raise ProjectConfigError(
                    f"Plaintext credential field {k!r} is forbidden in {context}."
                )
            _reject_secret_keys(v, context)
    elif isinstance(obj, list):
        for item in obj:
            _reject_secret_keys(item, context)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class _GlobalConfigSchema(_StrictModel):
    schema_version: StrictStr = PROJECT_SCHEMA_VERSION
    default_provider: StrictStr = "ollama"
    default_model: StrictStr = "qwen2.5-coder:7b"
    ollama_base_url: StrictStr = "http://127.0.0.1:11434"
    ollama_timeout_s: StrictFloat | StrictInt = 30.0
    log_level: StrictStr = LogLevel.INFO.value
    default_reports_dir: StrictStr = "reports"
    secret_env_refs: dict[StrictStr, StrictStr] = Field(default_factory=dict)


class _RunnerLimitsSchema(_StrictModel):
    max_steps_per_sequence: StrictInt = 50
    request_timeout_s: StrictFloat | StrictInt = 10.0
    total_timeout_s: StrictFloat | StrictInt = 60.0
    max_response_bytes: StrictInt = 1_048_576
    max_response_header_bytes: StrictInt = 16_384


class _StateFlowLimitsSchema(_StrictModel):
    max_transitions_per_scenario: StrictInt = 8
    max_scenarios: StrictInt = 25
    max_entities: StrictInt = 32
    max_state_variables: StrictInt = 128
    max_transitions: StrictInt = 64
    max_dependencies: StrictInt = 256
    max_graph_depth: StrictInt = 5
    max_variants_per_requirement: StrictInt = 4
    max_json_depth: StrictInt = 16
    max_json_collection_size: StrictInt = 256
    max_enrichment_prompt_chars: StrictInt = 32_000
    max_enrichment_retries: StrictInt = 1


class _ExplainerLimitsSchema(_StrictModel):
    max_requirements: StrictInt = 32
    max_evidence_items_per_requirement: StrictInt = 16
    max_text_chars_per_item: StrictInt = 240
    max_input_chars: StrictInt = 24_000
    max_prompt_chars: StrictInt = 32_000
    max_response_bytes: StrictInt = 256 * 1024
    max_retries: StrictInt = 1


class _ProjectConfigSchema(_StrictModel):
    project_name: StrictStr
    default_provider: StrictStr | None = None
    default_model: StrictStr | None = None
    target_base_url: StrictStr | None = None
    allow_private_network: StrictBool = False
    allow_loopback: StrictBool = True
    runner_limits: _RunnerLimitsSchema = Field(default_factory=_RunnerLimitsSchema)
    stateflow_limits: _StateFlowLimitsSchema = Field(default_factory=_StateFlowLimitsSchema)
    explainer_limits: _ExplainerLimitsSchema = Field(default_factory=_ExplainerLimitsSchema)
    enable_explanation_default: StrictBool = False
    report_dir: StrictStr = "reports"
    log_level: StrictStr | None = None


class _ProjectMetadataSchema(_StrictModel):
    project_id: StrictStr
    project_name: StrictStr
    schema_version: StrictStr
    featureguard_version: StrictStr = FEATUREGUARD_COMPAT_VERSION
    created_at: StrictStr


class _ProjectManifestSchema(_StrictModel):
    metadata: _ProjectMetadataSchema
    config: _ProjectConfigSchema


def default_global_config_path(env: Mapping[str, str] | None = None) -> Path:
    """Return the platform-appropriate default global user config file path."""
    source = os.environ if env is None else env
    if "FEATUREGUARD_GLOBAL_CONFIG" in source and source["FEATUREGUARD_GLOBAL_CONFIG"].strip():
        return Path(source["FEATUREGUARD_GLOBAL_CONFIG"].strip())
    if os.name == "nt":
        base = source.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "FeatureGuard" / "config.json"
    xdg = source.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(xdg) / "featureguard" / "config.json"


def parse_global_user_config(
    raw: Mapping[str, Any],
    *,
    env: Mapping[str, str] | None = None,
) -> GlobalUserConfig:
    """Strictly validate and parse GlobalUserConfig from a JSON mapping."""
    if not isinstance(raw, Mapping):
        raise ProjectConfigError("Global configuration must be a JSON object.")
    _reject_secret_keys(raw, "global configuration")
    try:
        parsed = _GlobalConfigSchema.model_validate(raw)
    except ValidationError as exc:
        raise ProjectConfigError(
            f"Invalid global configuration ({exc.error_count()} errors)."
        ) from exc

    if parsed.schema_version != PROJECT_SCHEMA_VERSION:
        raise ProjectConfigError(
            f"Unsupported global config schema_version {parsed.schema_version!r}."
        )
    try:
        llm_cfg = LLMConfig(
            model=parsed.default_model,
            provider=parsed.default_provider,
            base_url=parsed.ollama_base_url,
            timeout_s=float(parsed.ollama_timeout_s),
        )
    except ValueError as exc:
        raise ProjectConfigError(str(exc)) from exc

    env_settings = Settings.from_env(env)
    try:
        level = LogLevel(parsed.log_level.strip().upper())
    except ValueError:
        level = env_settings.log_level

    return GlobalUserConfig(
        default_provider=llm_cfg.provider,
        default_model=llm_cfg.model,
        ollama_base_url=llm_cfg.base_url,
        ollama_timeout_s=llm_cfg.timeout_s,
        log_level=level,
        default_reports_dir=parsed.default_reports_dir,
        secret_env_refs=parsed.secret_env_refs,
    )


def load_global_user_config(
    config_path: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> GlobalUserConfig:
    """Load global user config if present, or return safe environment-derived defaults."""
    from featureguard.project.storage import read_strict_json_file

    target = Path(config_path) if config_path is not None else default_global_config_path(env)
    env_settings = Settings.from_env(env)
    if not target.exists():
        return GlobalUserConfig(log_level=env_settings.log_level)
    data = read_strict_json_file(target)
    return parse_global_user_config(data, env=env)


def parse_project_manifest(
    raw: Mapping[str, Any],
) -> tuple[ProjectMetadata, ProjectConfig]:
    """Strictly validate and parse featureguard.json into (ProjectMetadata, ProjectConfig)."""
    if not isinstance(raw, Mapping):
        raise ProjectConfigError("Project manifest must be a JSON object.")
    _reject_secret_keys(raw, "project manifest")
    try:
        parsed = _ProjectManifestSchema.model_validate(raw)
    except ValidationError as exc:
        raise ProjectConfigError(
            f"Invalid project manifest ({exc.error_count()} errors)."
        ) from exc

    if parsed.metadata.schema_version != PROJECT_SCHEMA_VERSION:
        raise ProjectConfigError(
            f"Unsupported project schema_version {parsed.metadata.schema_version!r}; "
            f"expected {PROJECT_SCHEMA_VERSION!r}."
        )
    try:
        created_at = datetime.fromisoformat(parsed.metadata.created_at)
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ProjectConfigError("Invalid created_at timestamp in project manifest.") from exc

    meta = ProjectMetadata(
        project_id=parsed.metadata.project_id,
        project_name=parsed.metadata.project_name,
        schema_version=parsed.metadata.schema_version,
        featureguard_version=parsed.metadata.featureguard_version,
        created_at=created_at,
    )

    cfg_raw = parsed.config
    if cfg_raw.project_name.strip() != meta.project_name:
        raise ProjectConfigError(
            "ProjectConfig.project_name must match ProjectMetadata.project_name."
        )

    validated_target: str | None = None
    if cfg_raw.target_base_url is not None:
        try:
            validated_target = validate_target_url(
                cfg_raw.target_base_url,
                allow_private_network=cfg_raw.allow_private_network,
                allow_loopback=cfg_raw.allow_loopback,
            )
        except TargetURLValidationError as exc:
            raise ProjectConfigError(f"Invalid target_base_url: {exc}") from exc

    try:
        runner_lim = RunnerLimits(**cfg_raw.runner_limits.model_dump())
        sf_lim = StateFlowLimits(**cfg_raw.stateflow_limits.model_dump())
        exp_lim = ExplainerLimits(**cfg_raw.explainer_limits.model_dump())
    except ValueError as exc:
        raise ProjectConfigError(str(exc)) from exc

    log_level: LogLevel | None = None
    if cfg_raw.log_level is not None:
        try:
            log_level = LogLevel(cfg_raw.log_level.strip().upper())
        except ValueError as exc:
            raise ProjectConfigError(f"Invalid log_level {cfg_raw.log_level!r}.") from exc

    config = ProjectConfig(
        project_name=cfg_raw.project_name,
        default_provider=cfg_raw.default_provider,
        default_model=cfg_raw.default_model,
        target_base_url=validated_target,
        allow_private_network=cfg_raw.allow_private_network,
        allow_loopback=cfg_raw.allow_loopback,
        runner_limits=runner_lim,
        stateflow_limits=sf_lim,
        explainer_limits=exp_lim,
        enable_explanation_default=cfg_raw.enable_explanation_default,
        report_dir=cfg_raw.report_dir,
        log_level=log_level,
    )
    return meta, config


def serialize_project_manifest(
    metadata: ProjectMetadata,
    config: ProjectConfig,
) -> dict[str, Any]:
    """Serialize ProjectMetadata and ProjectConfig into a deterministic JSON dict (no secrets)."""
    return {
        "config": {
            "allow_loopback": config.allow_loopback,
            "allow_private_network": config.allow_private_network,
            "default_model": config.default_model,
            "default_provider": config.default_provider,
            "enable_explanation_default": config.enable_explanation_default,
            "explainer_limits": {
                "max_evidence_items_per_requirement": config.explainer_limits.max_evidence_items_per_requirement,
                "max_input_chars": config.explainer_limits.max_input_chars,
                "max_prompt_chars": config.explainer_limits.max_prompt_chars,
                "max_requirements": config.explainer_limits.max_requirements,
                "max_response_bytes": config.explainer_limits.max_response_bytes,
                "max_retries": config.explainer_limits.max_retries,
                "max_text_chars_per_item": config.explainer_limits.max_text_chars_per_item,
            },
            "log_level": config.log_level.value if config.log_level is not None else None,
            "project_name": config.project_name,
            "report_dir": config.report_dir,
            "runner_limits": {
                "max_response_bytes": config.runner_limits.max_response_bytes,
                "max_response_header_bytes": config.runner_limits.max_response_header_bytes,
                "max_steps_per_sequence": config.runner_limits.max_steps_per_sequence,
                "request_timeout_s": config.runner_limits.request_timeout_s,
                "total_timeout_s": config.runner_limits.total_timeout_s,
            },
            "stateflow_limits": {
                "max_dependencies": config.stateflow_limits.max_dependencies,
                "max_enrichment_prompt_chars": config.stateflow_limits.max_enrichment_prompt_chars,
                "max_enrichment_retries": config.stateflow_limits.max_enrichment_retries,
                "max_entities": config.stateflow_limits.max_entities,
                "max_graph_depth": config.stateflow_limits.max_graph_depth,
                "max_json_collection_size": config.stateflow_limits.max_json_collection_size,
                "max_json_depth": config.stateflow_limits.max_json_depth,
                "max_scenarios": config.stateflow_limits.max_scenarios,
                "max_state_variables": config.stateflow_limits.max_state_variables,
                "max_transitions": config.stateflow_limits.max_transitions,
                "max_transitions_per_scenario": config.stateflow_limits.max_transitions_per_scenario,
                "max_variants_per_requirement": config.stateflow_limits.max_variants_per_requirement,
            },
            "target_base_url": config.target_base_url,
        },
        "metadata": {
            "created_at": metadata.created_at.isoformat(),
            "featureguard_version": metadata.featureguard_version,
            "project_id": metadata.project_id,
            "project_name": metadata.project_name,
            "schema_version": metadata.schema_version,
        },
    }


def resolve_project_config(
    project_config: ProjectConfig,
    global_config: GlobalUserConfig,
) -> ResolvedProjectConfig:
    """Resolve effective configuration with Project > Global > Env-defaults precedence."""
    provider = (
        project_config.default_provider
        if project_config.default_provider is not None
        else global_config.default_provider
    )
    model = (
        project_config.default_model
        if project_config.default_model is not None
        else global_config.default_model
    )
    log_level = (
        project_config.log_level
        if project_config.log_level is not None
        else global_config.log_level
    )
    return ResolvedProjectConfig(
        project_name=project_config.project_name,
        provider=provider,
        model=model,
        ollama_base_url=global_config.ollama_base_url,
        ollama_timeout_s=global_config.ollama_timeout_s,
        target_base_url=project_config.target_base_url,
        allow_private_network=project_config.allow_private_network,
        allow_loopback=project_config.allow_loopback,
        runner_limits=project_config.runner_limits,
        stateflow_limits=project_config.stateflow_limits,
        explainer_limits=project_config.explainer_limits,
        enable_explanation_default=project_config.enable_explanation_default,
        report_dir=project_config.report_dir or global_config.default_reports_dir,
        log_level=log_level,
        secret_env_refs=global_config.secret_env_refs,
    )
