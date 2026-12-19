"""Handlers for `featureguard project info` and `featureguard project validate` (M8.3)."""

import argparse
from pathlib import Path

from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.services import ProjectService

_MANIFEST_FILENAME = "featureguard.json"
_REQUIRED_DIRS: tuple[str, ...] = (
    "requirements",
    "models",
    "approvals",
    "bindings",
    "runs",
    "reports",
    "artifacts",
)


def resolve_project_path(
    global_path: str | None,
    sub_path: str | None,
    *,
    required: bool = True,
    cwd: Path | None = None,
) -> Path | None:
    """Resolve explicit --project-path or unambiguous cwd project."""
    if global_path is not None and not str(global_path).strip():
        raise CLIError("--project-path must be a non-empty path.", ExitCode.INVALID_USAGE)
    if sub_path is not None and not str(sub_path).strip():
        raise CLIError("--project-path must be a non-empty path.", ExitCode.INVALID_USAGE)

    if global_path is not None and sub_path is not None:
        if Path(global_path).resolve() != Path(sub_path).resolve():
            raise CLIError(
                "Conflicting --project-path values were provided.",
                ExitCode.INVALID_USAGE,
            )
        return Path(global_path)
    if global_path is not None:
        return Path(global_path)
    if sub_path is not None:
        return Path(sub_path)

    active_cwd = cwd if cwd is not None else Path.cwd()
    if (active_cwd / _MANIFEST_FILENAME).exists():
        return active_cwd

    if required:
        raise CLIError(
            "No FeatureGuard project found in the current directory.",
            ExitCode.PROJECT_INVALID,
            hint="Pass --project-path <dir>, or run 'featureguard init <name>' in this directory.",
        )
    return None


def handle_project_info(
    args: argparse.Namespace,
    *,
    project_service: ProjectService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Display project metadata, directory status, and non-secret configuration."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    handle = project_service.open_project(project_path)
    info = project_service.get_project_info(handle)
    dir_status = {d: (handle.root_path / d).is_dir() for d in _REQUIRED_DIRS}
    resolved = handle.resolved_config

    if output.json_mode:
        output.emit_json(
            {
                "project_id": info.project_id,
                "project_name": info.project_name,
                "root_path": info.root_path,
                "schema_version": info.schema_version,
                "featureguard_version": info.featureguard_version,
                "created_at": info.created_at.isoformat(),
                "directories": dir_status,
                "config": {
                    "provider": resolved.provider,
                    "model": resolved.model,
                    "ollama_base_url": resolved.ollama_base_url,
                    "ollama_timeout_s": resolved.ollama_timeout_s,
                    "target_base_url": resolved.target_base_url,
                    "allow_private_network": resolved.allow_private_network,
                    "allow_loopback": resolved.allow_loopback,
                    "enable_explanation_default": resolved.enable_explanation_default,
                    "report_dir": resolved.report_dir,
                    "log_level": resolved.log_level.value,
                    "secret_env_ref_names": sorted(resolved.secret_env_refs.keys()),
                },
            }
        )
    else:
        output.heading("Project Information")
        output.field("Project Name", info.project_name)
        output.field("Project ID", info.project_id)
        output.field("Project Version (Schema)", info.schema_version)
        output.field("Compatibility Version (Schema)", info.featureguard_version)
        output.field("Location", info.root_path)

        output.heading("Required Directories")
        for dirname, present in dir_status.items():
            level = "ok" if present else "fail"
            state = "present" if present else "missing"
            output.status_line(level, f"{dirname}: {state}")

        output.heading("Configuration (Secret-Safe)")
        output.field("Provider", resolved.provider)
        output.field("Model", resolved.model)
        output.field("Ollama URL", resolved.ollama_base_url)
        output.field("Target Base URL", resolved.target_base_url or "(not set)")
        output.field("Allow Loopback", resolved.allow_loopback)
        output.field("Allow Private Network", resolved.allow_private_network)
        output.field("Report Directory", resolved.report_dir)
        output.field("Log Level", resolved.log_level.value)

    return int(ExitCode.OK)


def handle_project_validate(
    args: argparse.Namespace,
    *,
    project_service: ProjectService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Validate project workspace layout, manifest, and configuration."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    result = project_service.validate_project(project_path)
    errors = [i for i in result.issues if i.severity.lower() == "error"]
    warnings = [i for i in result.issues if i.severity.lower() != "error"]

    if output.json_mode:
        output.emit_json(
            {
                "is_valid": result.is_valid,
                "project_id": result.project_id,
                "schema_version": result.schema_version,
                "issues": [
                    {
                        "code": issue.code,
                        "severity": issue.severity,
                        "path": issue.path,
                        "message": issue.message,
                    }
                    for issue in result.issues
                ],
            }
        )
    else:
        output.heading("Project Validation")
        if result.is_valid:
            output.status_line("ok", "Project workspace is valid.")
        else:
            output.status_line("fail", "Project workspace validation failed.")
        if result.project_id:
            output.field("Project ID", result.project_id)
        if result.schema_version:
            output.field("Schema Version", result.schema_version)

        if errors:
            output.heading("Validation Issues")
            for issue in errors:
                output.status_line("fail", f"[{issue.code}] {issue.path}: {issue.message}")
        if warnings:
            output.heading("Warnings")
            for issue in warnings:
                output.status_line("warn", f"[{issue.code}] {issue.path}: {issue.message}")

    return int(ExitCode.OK if result.is_valid else ExitCode.PROJECT_INVALID)
