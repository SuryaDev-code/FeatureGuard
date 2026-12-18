"""Project workspace management service (M8.2)."""

from collections.abc import Mapping
import os
from pathlib import Path

from featureguard.config import ENV_PREFIX, Settings
from featureguard.llm.base import LLMProvider
from featureguard.llm.config import LLMConfig
from featureguard.llm.ollama import OllamaProvider
from featureguard.project import (
    PROJECT_MANIFEST_FILENAME,
    PROJECT_SCHEMA_VERSION,
    ArtifactCategory,
    ArtifactInfo,
    GlobalUserConfig,
    ProjectConfig,
    ProjectError,
    ProjectHandle,
    ProjectInfo,
    ProjectNotFoundError,
    ProjectValidationResult,
    create_project as _create_project,
    default_global_config_path as _default_global_config_path,
    get_project_info as _get_project_info,
    list_artifacts as _list_artifacts,
    load_global_user_config as _load_global_user_config,
    open_project as _open_project,
    parse_global_user_config as _parse_global_user_config,
    read_strict_json_file as _read_strict_json_file,
    validate_project as _validate_project,
    write_atomic_json_file as _write_atomic_json_file,
)
from featureguard.services.errors import ServiceNotFoundError, ServiceValidationError
from featureguard.services.models import (
    ConfigShowResult,
    ConfigValidationIssue,
    ConfigValidationResult,
)


class ProjectService:
    """Framework-agnostic application service for FeatureGuard project workspaces."""

    def create_project(
        self,
        root_path: str | Path,
        project_name: str,
        *,
        config: ProjectConfig | None = None,
        global_config_path: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProjectHandle:
        """Create and initialize a new FeatureGuard project workspace."""
        try:
            return _create_project(
                root_path,
                project_name,
                config=config,
                global_config_path=global_config_path,
                env=env,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def open_project(
        self,
        root_path: str | Path,
        *,
        global_config_path: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProjectHandle:
        """Open and validate an existing FeatureGuard project workspace."""
        try:
            return _open_project(
                root_path,
                global_config_path=global_config_path,
                env=env,
            )
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def get_project_info(self, project: ProjectHandle | str | Path) -> ProjectInfo:
        """Return summary metadata and artifact counts for a project workspace."""
        try:
            return _get_project_info(project)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def validate_project(self, project_root: str | Path) -> ProjectValidationResult:
        """Validate workspace layout, manifest, and configuration."""
        return _validate_project(project_root)

    def list_category_artifacts(
        self,
        project_root: str | Path,
        category: ArtifactCategory,
    ) -> tuple[ArtifactInfo, ...]:
        """List persisted JSON artifacts in a specific project category."""
        handle = self.open_project(project_root)
        try:
            return _list_artifacts(handle.root_path, category)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def load_global_config(
        self,
        global_config_path: str | Path | None = None,
        *,
        env: Mapping[str, str] | None = None,
    ) -> GlobalUserConfig:
        """Load global user defaults and environment overrides."""
        try:
            return _load_global_user_config(global_config_path, env=env)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def resolve_effective_config(
        self,
        project_root: str | Path,
        *,
        global_config_path: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProjectConfig:
        """Open project and return its resolved effective ProjectConfig."""
        return self.open_project(
            project_root,
            global_config_path=global_config_path,
            env=env,
        ).config

    def build_local_provider(
        self,
        project_root: str | Path,
        *,
        model: str | None = None,
        global_config_path: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> LLMProvider:
        """Construct the configured local OllamaProvider without exposing secrets."""
        handle = self.open_project(
            project_root,
            global_config_path=global_config_path,
            env=env,
        )
        resolved = handle.resolved_config
        if resolved.provider != "ollama":
            raise ServiceValidationError(
                f"Unsupported provider {resolved.provider!r}; only local 'ollama' is permitted."
            )
        selected_model = model.strip() if isinstance(model, str) and model.strip() else resolved.model
        try:
            cfg = LLMConfig(
                model=selected_model,
                provider="ollama",
                base_url=resolved.ollama_base_url,
                timeout_s=resolved.ollama_timeout_s,
                allow_cloud_fallback=False,
            )
        except ValueError as exc:
            raise ServiceValidationError(f"Invalid LLM provider configuration: {exc}") from exc
        return OllamaProvider(cfg)

    def show_config(
        self,
        project_root: str | Path | None = None,
        *,
        global_config_path: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ConfigShowResult:
        """Return secret-safe effective configuration and source attribution."""
        source_env = os.environ if env is None else env
        global_path = (
            Path(global_config_path)
            if global_config_path is not None
            else _default_global_config_path(source_env)
        )
        global_exists = global_path.exists()
        global_cfg = self.load_global_config(global_path, env=source_env)
        env_log_set = f"{ENV_PREFIX}LOG_LEVEL" in source_env

        default_global = GlobalUserConfig()
        global_source = "global_config" if global_exists else "default"

        if project_root is not None:
            handle = self.open_project(
                project_root,
                global_config_path=global_path,
                env=source_env,
            )
            proj_path = handle.root_path / PROJECT_MANIFEST_FILENAME
            res = handle.resolved_config
            cfg = handle.config

            effective: dict[str, object] = {
                "project_name": res.project_name,
                "provider": res.provider,
                "model": res.model,
                "ollama_base_url": res.ollama_base_url,
                "ollama_timeout_s": res.ollama_timeout_s,
                "target_base_url": res.target_base_url,
                "allow_private_network": res.allow_private_network,
                "allow_loopback": res.allow_loopback,
                "enable_explanation_default": res.enable_explanation_default,
                "report_dir": res.report_dir,
                "log_level": res.log_level.value,
                "secret_env_refs": dict(res.secret_env_refs),
            }
            sources: dict[str, str] = {
                "project_name": "project_config",
                "provider": "project_config" if cfg.default_provider is not None else global_source,
                "model": "project_config" if cfg.default_model is not None else global_source,
                "ollama_base_url": global_source,
                "ollama_timeout_s": global_source,
                "target_base_url": "project_config" if cfg.target_base_url is not None else "default",
                "allow_private_network": "project_config",
                "allow_loopback": "project_config",
                "enable_explanation_default": "project_config",
                "report_dir": "project_config" if cfg.report_dir != "reports" else global_source,
                "log_level": (
                    "project_config"
                    if cfg.log_level is not None
                    else ("global_config" if global_exists else ("env" if env_log_set else "default"))
                ),
                "secret_env_refs": "global_config" if res.secret_env_refs else "default",
            }
            return ConfigShowResult(
                global_config_path=str(global_path),
                global_config_exists=global_exists,
                project_config_path=str(proj_path),
                project_config_exists=proj_path.exists(),
                precedence=(
                    "per_run_overrides",
                    "project_config",
                    "global_config_and_env",
                ),
                effective_values=effective,
                value_sources=sources,
            )

        effective = {
            "provider": global_cfg.default_provider,
            "model": global_cfg.default_model,
            "ollama_base_url": global_cfg.ollama_base_url,
            "ollama_timeout_s": global_cfg.ollama_timeout_s,
            "target_base_url": None,
            "allow_private_network": False,
            "allow_loopback": True,
            "enable_explanation_default": False,
            "report_dir": global_cfg.default_reports_dir,
            "log_level": global_cfg.log_level.value,
            "secret_env_refs": dict(global_cfg.secret_env_refs),
        }
        sources = {
            "provider": global_source if global_cfg.default_provider != default_global.default_provider or global_exists else "default",
            "model": global_source if global_cfg.default_model != default_global.default_model or global_exists else "default",
            "ollama_base_url": global_source,
            "ollama_timeout_s": global_source,
            "target_base_url": "default",
            "allow_private_network": "default",
            "allow_loopback": "default",
            "enable_explanation_default": "default",
            "report_dir": global_source,
            "log_level": "global_config" if global_exists else ("env" if env_log_set else "default"),
            "secret_env_refs": "global_config" if global_cfg.secret_env_refs else "default",
        }
        return ConfigShowResult(
            global_config_path=str(global_path),
            global_config_exists=global_exists,
            project_config_path=None,
            project_config_exists=False,
            precedence=(
                "per_run_overrides",
                "project_config",
                "global_config_and_env",
            ),
            effective_values=effective,
            value_sources=sources,
        )

    def init_global_config(
        self,
        *,
        global_config_path: str | Path | None = None,
        env: Mapping[str, str] | None = None,
        overwrite: bool = False,
    ) -> Path:
        """Create a safe default global configuration file using atomic writes."""
        source_env = os.environ if env is None else env
        target = (
            Path(global_config_path)
            if global_config_path is not None
            else _default_global_config_path(source_env)
        )
        if os.path.islink(target):
            raise ServiceValidationError(
                f"Refusing to write global configuration through symlink: {target}"
            )
        if target.exists() and not overwrite:
            raise ServiceValidationError(
                f"Global configuration already exists at {target}; pass --overwrite to replace it."
            )

        defaults = GlobalUserConfig(log_level=Settings.from_env(source_env).log_level)
        payload: dict[str, object] = {
            "schema_version": PROJECT_SCHEMA_VERSION,
            "default_provider": defaults.default_provider,
            "default_model": defaults.default_model,
            "ollama_base_url": defaults.ollama_base_url,
            "ollama_timeout_s": defaults.ollama_timeout_s,
            "log_level": defaults.log_level.value,
            "default_reports_dir": defaults.default_reports_dir,
            "secret_env_refs": {},
        }
        try:
            _parse_global_user_config(payload, env=source_env)
            target.parent.mkdir(parents=True, exist_ok=True)
            _write_atomic_json_file(target, payload, overwrite=overwrite)
        except (ProjectError, OSError) as exc:
            raise ServiceValidationError(
                f"Failed to write global configuration: {exc}"
            ) from exc
        return target

    def validate_config(
        self,
        project_root: str | Path | None = None,
        *,
        global_config_path: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ConfigValidationResult:
        """Validate global configuration and optional project configuration without repairing."""
        source_env = os.environ if env is None else env
        global_path = (
            Path(global_config_path)
            if global_config_path is not None
            else _default_global_config_path(source_env)
        )
        issues: list[ConfigValidationIssue] = []

        global_exists = os.path.lexists(global_path)
        if global_exists:
            try:
                raw_global = _read_strict_json_file(global_path)
                _parse_global_user_config(raw_global, env=source_env)
            except ProjectError as exc:
                issues.append(
                    ConfigValidationIssue(
                        source="global_config",
                        code="INVALID_GLOBAL_CONFIG",
                        message=str(exc),
                    )
                )

        proj_path_str: str | None = None
        proj_exists = False
        if project_root is not None:
            proj_dir = Path(project_root)
            manifest_path = proj_dir / PROJECT_MANIFEST_FILENAME
            proj_path_str = str(manifest_path)
            proj_exists = os.path.lexists(manifest_path)
            proj_res = _validate_project(proj_dir)
            if not proj_res.is_valid:
                for p_issue in proj_res.issues:
                    issues.append(
                        ConfigValidationIssue(
                            source="project_config",
                            code=p_issue.code,
                            message=p_issue.message,
                        )
                    )

        return ConfigValidationResult(
            is_valid=len(issues) == 0,
            global_config_path=str(global_path),
            global_config_exists=global_exists,
            project_config_path=proj_path_str,
            project_config_exists=proj_exists,
            issues=tuple(issues),
        )
