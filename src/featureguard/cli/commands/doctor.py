"""Handler for `featureguard doctor` (M8.3)."""

import argparse
from collections.abc import Callable
from pathlib import Path

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.llm.base import LLMProvider
from featureguard.services import DoctorService


def handle_doctor(
    args: argparse.Namespace,
    *,
    doctor_service: DoctorService,
    output: OutputWriter,
    provider_factory: Callable[[], LLMProvider | None] | None = None,
    cwd: Path | None = None,
) -> int:
    """Run operational and workspace diagnostics via DoctorService."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=False,
        cwd=cwd,
    )
    check_provider = bool(getattr(args, "check_provider", False))
    provider = provider_factory() if (check_provider and provider_factory is not None) else None

    report = doctor_service.run_doctor(
        project_path,
        provider=provider,
        check_provider=check_provider and provider is None,
    )

    checks_by_name = {c.name: c for c in report.checks}
    warnings_and_errors = [c for c in report.checks if c.status in ("warn", "fail")]

    if output.json_mode:
        output.emit_json(
            {
                "healthy": report.healthy,
                "python_version": report.python_version,
                "featureguard_version": report.featureguard_version,
                "supported_schemas": dict(report.supported_schemas),
                "project_valid": report.project_valid,
                "provider_health": (
                    {
                        "provider": report.provider_health.provider,
                        "model": report.provider_health.model,
                        "server_reachable": report.provider_health.server_reachable,
                        "model_available": report.provider_health.model_available,
                        "detail": report.provider_health.detail,
                    }
                    if report.provider_health is not None
                    else None
                ),
                "checks": [
                    {
                        "name": c.name,
                        "status": c.status,
                        "detail": c.detail,
                    }
                    for c in report.checks
                ],
            }
        )
    else:
        output.heading("Runtime")
        py_check = checks_by_name.get("python_runtime")
        output.status_line(
            py_check.status if py_check else "ok",
            py_check.detail if py_check else f"Python {report.python_version}",
        )

        output.heading("FeatureGuard Installation / Version")
        output.field("Compatibility Version (Schema)", report.featureguard_version)
        for schema_name, schema_ver in sorted(report.supported_schemas.items()):
            output.field(f"Schema ({schema_name})", schema_ver)

        output.heading("Project Workspace")
        proj_check = checks_by_name.get("project_workspace")
        if proj_check is not None:
            output.status_line(proj_check.status, proj_check.detail)
        else:
            output.status_line("info", "No project workspace selected.")

        output.heading("Configuration")
        cfg_check = checks_by_name.get("global_config")
        if cfg_check is not None:
            output.status_line(cfg_check.status, cfg_check.detail)

        output.heading("Provider Health")
        prov_check = checks_by_name.get("llm_provider")
        if prov_check is not None:
            output.status_line(prov_check.status, prov_check.detail)
        else:
            output.status_line(
                "info",
                "Optional provider check skipped (pass --check-provider to inspect).",
            )

        output.heading("Warnings and Errors")
        if not warnings_and_errors:
            output.status_line("ok", "No warnings or errors.")
        else:
            for item in warnings_and_errors:
                output.status_line(item.status, f"{item.name}: {item.detail}")

    if report.healthy:
        return int(ExitCode.OK)
    if report.project_valid is False:
        return int(ExitCode.PROJECT_INVALID)
    prov_check = checks_by_name.get("llm_provider")
    if prov_check is not None and prov_check.status == "fail":
        return int(ExitCode.PROVIDER_OR_EXECUTION_ERROR)
    return int(ExitCode.GENERAL_FAILURE)
