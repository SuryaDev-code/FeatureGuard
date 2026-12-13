"""Project workspace management service (M8.2)."""

from collections.abc import Mapping
from pathlib import Path

from featureguard.llm.base import LLMProvider
from featureguard.llm.config import LLMConfig
from featureguard.llm.ollama import OllamaProvider
from featureguard.project import (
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
    get_project_info as _get_project_info,
    list_artifacts as _list_artifacts,
    load_global_user_config as _load_global_user_config,
    open_project as _open_project,
    validate_project as _validate_project,
)
from featureguard.services.errors import ServiceNotFoundError, ServiceValidationError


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
