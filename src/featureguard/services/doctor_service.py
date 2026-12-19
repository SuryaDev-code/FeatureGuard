"""Secret-safe operational and workspace diagnostic service (M8.2)."""

from collections.abc import Mapping
from pathlib import Path
import platform

from featureguard.llm.base import LLMProvider, SupportsHealthCheck
from featureguard.llm.config import LLMConfig
from featureguard.llm.ollama import OllamaProvider
from featureguard.project import (
    FEATUREGUARD_COMPAT_VERSION,
    PROJECT_SCHEMA_VERSION,
    load_global_user_config,
    open_project,
    validate_project,
)
from featureguard.services.models import (
    DOMAIN_SERIALIZATION_VERSION,
    DoctorCheckItem,
    DoctorReport,
)


class DoctorService:
    """Application service for diagnosing environment, project, and provider readiness."""

    def run_doctor(
        self,
        project_root: str | Path | None = None,
        *,
        provider: LLMProvider | None = None,
        check_provider: bool = False,
        global_config_path: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> DoctorReport:
        """Run non-destructive environment, config, workspace, and provider checks."""
        checks: list[DoctorCheckItem] = []
        healthy = True

        py_ver = platform.python_version()
        checks.append(
            DoctorCheckItem(
                name="python_runtime",
                status="ok",
                detail=f"Python {py_ver}",
            )
        )

        try:
            global_cfg = load_global_user_config(global_config_path, env=env)
            checks.append(
                DoctorCheckItem(
                    name="global_config",
                    status="ok",
                    detail=(
                        f"provider={global_cfg.default_provider}, "
                        f"log_level={global_cfg.log_level.value}"
                    ),
                )
            )
        except Exception as exc:
            healthy = False
            checks.append(
                DoctorCheckItem(
                    name="global_config",
                    status="fail",
                    detail=f"Global config error: {exc}",
                )
            )

        project_valid: bool | None = None
        if project_root is not None:
            validation = validate_project(project_root)
            project_valid = validation.is_valid
            if validation.is_valid:
                checks.append(
                    DoctorCheckItem(
                        name="project_workspace",
                        status="ok",
                        detail="Project workspace layout and manifest valid.",
                    )
                )
            else:
                healthy = False
                codes = ", ".join(issue.code for issue in validation.issues) or "INVALID_PROJECT"
                checks.append(
                    DoctorCheckItem(
                        name="project_workspace",
                        status="fail",
                        detail=f"Project validation failed: {codes}",
                    )
                )

        active_provider = provider
        if active_provider is None and check_provider:
            try:
                if project_root is not None and project_valid:
                    handle = open_project(
                        project_root,
                        global_config_path=global_config_path,
                        env=env,
                    )
                    prov_name = handle.resolved_config.provider
                    model_name = handle.resolved_config.model
                    base_url = handle.resolved_config.ollama_base_url
                    timeout_s = handle.resolved_config.ollama_timeout_s
                else:
                    cfg = load_global_user_config(global_config_path, env=env)
                    prov_name = cfg.default_provider
                    model_name = cfg.default_model
                    base_url = cfg.ollama_base_url
                    timeout_s = cfg.ollama_timeout_s
                if prov_name == "ollama":
                    active_provider = OllamaProvider(
                        LLMConfig(
                            model=model_name,
                            provider="ollama",
                            base_url=base_url,
                            timeout_s=timeout_s,
                        )
                    )
            except Exception as exc:
                healthy = False
                checks.append(
                    DoctorCheckItem(
                        name="llm_provider",
                        status="fail",
                        detail=f"Failed to initialize provider for health check: {exc}",
                    )
                )

        provider_health = None
        if active_provider is not None:
            if isinstance(active_provider, SupportsHealthCheck):
                provider_health = active_provider.check_health()
                if provider_health.server_reachable and provider_health.model_available:
                    checks.append(
                        DoctorCheckItem(
                            name="llm_provider",
                            status="ok",
                            detail=(
                                f"provider={provider_health.provider}, "
                                f"model={provider_health.model}"
                            ),
                        )
                    )
                else:
                    healthy = False
                    if not provider_health.server_reachable:
                        detail = (
                            f"provider={provider_health.provider}, "
                            f"model={provider_health.model}, "
                            f"reachable=False, "
                            f"model_available={provider_health.model_available} "
                            "(server is unreachable; start local Ollama with 'ollama serve')"
                        )
                    elif not provider_health.model_available:
                        detail = (
                            f"provider={provider_health.provider}, "
                            f"model={provider_health.model}, "
                            f"reachable=True, "
                            f"model_available=False "
                            f"(model '{provider_health.model}' is not available; run 'ollama pull {provider_health.model}')"
                        )
                    else:
                        detail = (
                            f"provider={provider_health.provider}, "
                            f"model={provider_health.model}, "
                            f"reachable={provider_health.server_reachable}, "
                            f"model_available={provider_health.model_available}"
                        )
                    checks.append(
                        DoctorCheckItem(
                            name="llm_provider",
                            status="fail",
                            detail=detail,
                        )
                    )
            else:
                checks.append(
                    DoctorCheckItem(
                        name="llm_provider",
                        status="warn",
                        detail="Configured provider does not implement SupportsHealthCheck.",
                    )
                )

        return DoctorReport(
            healthy=healthy,
            python_version=py_ver,
            featureguard_version=FEATUREGUARD_COMPAT_VERSION,
            supported_schemas={
                "project": PROJECT_SCHEMA_VERSION,
                "domain": DOMAIN_SERIALIZATION_VERSION,
            },
            project_valid=project_valid,
            provider_health=provider_health,
            checks=tuple(checks),
        )
