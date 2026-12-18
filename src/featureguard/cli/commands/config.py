"""Handlers for `featureguard config` commands (M9.3A)."""

import argparse
from pathlib import Path
from typing import Any

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.services import ProjectService

_SENSITIVE_KEY_WORDS = ("secret", "token", "password", "passwd", "api_key", "apikey", "credential")


def _redact_effective_values(values: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in values.items():
        if key == "secret_env_refs" and isinstance(val, dict):
            # Preserve only mapping of secret ref name -> env var name (never env var values)
            out[key] = dict(val)
        elif any(word in key.lower() for word in _SENSITIVE_KEY_WORDS):
            out[key] = "<REDACTED>"
        else:
            out[key] = val
    return out


def handle_config_show(
    args: argparse.Namespace,
    *,
    project_service: ProjectService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Display configuration locations, precedence, and secret-safe effective values."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=False,
        cwd=cwd,
    )
    res = project_service.show_config(project_path)
    safe_values = _redact_effective_values(dict(res.effective_values))

    if output.json_mode:
        output.emit_json(
            {
                "global_config_path": res.global_config_path,
                "global_config_exists": res.global_config_exists,
                "project_config_path": res.project_config_path,
                "project_config_exists": res.project_config_exists,
                "precedence": list(res.precedence),
                "effective_values": safe_values,
                "value_sources": dict(res.value_sources),
            }
        )
    else:
        output.heading("Configuration Locations")
        global_state = "present" if res.global_config_exists else "not found (using defaults/env)"
        output.field("Global Config", f"{res.global_config_path} [{global_state}]")
        if res.project_config_path is not None:
            proj_state = "present" if res.project_config_exists else "not found"
            output.field("Project Config", f"{res.project_config_path} [{proj_state}]")
        else:
            output.field("Project Config", "(no project workspace selected)")

        output.heading("Precedence (Highest to Lowest)")
        output.line("  " + " > ".join(res.precedence))

        output.heading("Effective Configuration (Secret-Safe)")
        for key, val in safe_values.items():
            src = res.value_sources.get(key, "default")
            output.field(f"{key} [{src}]", val)

    return int(ExitCode.OK)


def handle_config_init(
    args: argparse.Namespace,
    *,
    project_service: ProjectService,
    output: OutputWriter,
) -> int:
    """Create a safe default global configuration file."""
    overwrite = bool(getattr(args, "overwrite", False))
    created_path = project_service.init_global_config(overwrite=overwrite)

    if output.json_mode:
        output.emit_json(
            {
                "status": "created",
                "global_config_path": str(created_path),
                "overwritten": overwrite,
            }
        )
    else:
        output.heading("Global Configuration Initialized")
        output.status_line("ok", f"Created global configuration at {created_path}.")
        output.field("Location", created_path)

    return int(ExitCode.OK)


def handle_config_validate(
    args: argparse.Namespace,
    *,
    project_service: ProjectService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Validate global configuration and optional project configuration."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=False,
        cwd=cwd,
    )
    res = project_service.validate_config(project_path)

    if output.json_mode:
        output.emit_json(
            {
                "is_valid": res.is_valid,
                "global_config_path": res.global_config_path,
                "global_config_exists": res.global_config_exists,
                "project_config_path": res.project_config_path,
                "project_config_exists": res.project_config_exists,
                "issues": [
                    {
                        "source": issue.source,
                        "code": issue.code,
                        "message": issue.message,
                    }
                    for issue in res.issues
                ],
            }
        )
    else:
        output.heading("Configuration Validation")
        global_note = "present" if res.global_config_exists else "missing (defaults/env apply)"
        output.field("Global Config", f"{res.global_config_path} [{global_note}]")
        if res.project_config_path is not None:
            proj_note = "present" if res.project_config_exists else "missing"
            output.field("Project Config", f"{res.project_config_path} [{proj_note}]")
        if res.is_valid:
            output.status_line("ok", "Configuration is valid.")
        else:
            output.status_line("fail", "Configuration validation failed.")
            for issue in res.issues:
                output.status_line("fail", f"[{issue.source}:{issue.code}] {issue.message}")

    return int(ExitCode.OK if res.is_valid else ExitCode.PROJECT_INVALID)
