"""CLI launcher for the SpecTrace local web dashboard (ESC-1.3F)."""

from __future__ import annotations

import argparse
from pathlib import Path
import socket
from typing import Any

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.dashboard import create_dashboard_app

DEFAULT_DASHBOARD_HOST = "127.0.0.1"
DEFAULT_DASHBOARD_PORT = 8765


def validate_dashboard_port(port: object) -> int:
    """Validate that the requested TCP port is an integer in 1..65535."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise CLIError(
            f"Invalid port {port!r}; expected an integer between 1 and 65535.",
            ExitCode.INVALID_USAGE,
        )
    if port < 1 or port > 65535:
        raise CLIError(
            f"Invalid port {port}; port must be between 1 and 65535.",
            ExitCode.INVALID_USAGE,
        )
    return port


def _parse_source_roots(raw_items: list[str] | None, cwd: Path | None) -> dict[str, Path]:
    roots: dict[str, Path] = {}
    for raw in raw_items or ():
        if "=" not in raw:
            raise CLIError(
                f"Invalid --source-root value {raw!r}; expected ID=PATH.",
                ExitCode.INVALID_USAGE,
                hint="Example: --source-root complete=.\\examples\\student_management\\complete\\app",
            )
        src_id, raw_path = raw.split("=", 1)
        clean_id = src_id.strip()
        clean_path = raw_path.strip()
        if not clean_id or not clean_path or "/" in clean_id or "\\" in clean_id or ".." in clean_id:
            raise CLIError(
                f"Invalid --source-root identifier or path: {raw!r}.",
                ExitCode.INVALID_USAGE,
            )
        if clean_id in roots:
            raise CLIError(
                f"Duplicate --source-root identifier: {clean_id!r}.",
                ExitCode.INVALID_USAGE,
            )
        p = Path(clean_path)
        resolved = p if (p.is_absolute() or cwd is None) else (cwd / p)
        if not resolved.is_dir():
            raise CLIError(
                f"Registered source directory does not exist: {clean_id!r}.",
                ExitCode.INVALID_USAGE,
            )
        roots[clean_id] = resolved
    return roots


def _check_port_available(host: str, port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
    except OSError as exc:
        raise CLIError(
            f"Cannot bind SpecTrace dashboard to {host}:{port} ({exc.strerror or type(exc).__name__}).",
            ExitCode.PROVIDER_OR_EXECUTION_ERROR,
            hint=f"Try a different port with 'featureguard dashboard --port {port + 1}'.",
        ) from exc
    finally:
        sock.close()


def handle_dashboard(
    args: argparse.Namespace,
    *,
    project_service: Any,
    requirement_service: Any,
    verification_service: Any,
    code_intel_service: Any,
    candidate_service: Any,
    coverage_service: Any,
    report_service: Any,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Start the local loopback-only SpecTrace dashboard in the foreground."""
    port = validate_dashboard_port(getattr(args, "port", DEFAULT_DASHBOARD_PORT))
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=False,
        cwd=cwd,
    )
    source_roots = _parse_source_roots(getattr(args, "source_roots", None), cwd)

    try:
        import uvicorn
    except ImportError as exc:
        raise CLIError(
            "Uvicorn is required to launch the SpecTrace dashboard.",
            ExitCode.PROVIDER_OR_EXECUTION_ERROR,
            hint="Install SpecTrace runtime dependencies with 'pip install .'.",
        ) from exc

    app = create_dashboard_app(
        default_project_root=project_path,
        allowed_source_roots=source_roots or None,
        project_service=project_service,
        requirement_service=requirement_service,
        verification_service=verification_service,
        code_intel_service=code_intel_service,
        candidate_service=candidate_service,
        coverage_service=coverage_service,
        report_service=report_service,
    )

    _check_port_available(DEFAULT_DASHBOARD_HOST, port)

    url = f"http://{DEFAULT_DASHBOARD_HOST}:{port}"
    output.heading("SpecTrace Local Dashboard")
    output.field("URL", url)
    output.field("Bind Address", f"{DEFAULT_DASHBOARD_HOST} (loopback only)")
    output.field("Active Project", str(project_path) if project_path is not None else "(select in UI)")
    output.field("Registered Sources", ", ".join(sorted(source_roots)) if source_roots else "(none)")
    output.status_line("info", "Press Ctrl+C to stop the dashboard server.")

    try:
        uvicorn.run(
            app,
            host=DEFAULT_DASHBOARD_HOST,
            port=port,
            log_level="warning",
        )
    except KeyboardInterrupt:
        output.status_line("info", "Dashboard server stopped.")
        return int(ExitCode.OK)
    except OSError as exc:
        raise CLIError(
            f"Dashboard server failed to start on {url} ({exc.strerror or type(exc).__name__}).",
            ExitCode.PROVIDER_OR_EXECUTION_ERROR,
        ) from exc

    return int(ExitCode.OK)
