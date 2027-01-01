"""CLI launcher for the SpecTrace desktop window (M29 step 1).

Opens the existing loopback-only dashboard inside a pywebview window with
no JS-to-Python bridge, debug/devtools disabled, and clean server shutdown
when the window closes.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import socket
import threading
import time
from typing import Any

from featureguard.cli.commands.dashboard import DEFAULT_DASHBOARD_HOST
from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.dashboard import create_dashboard_app

DESKTOP_WINDOW_TITLE = "SpecTrace"
_SERVER_START_TIMEOUT_S = 10.0
_SERVER_STOP_TIMEOUT_S = 5.0


def _bind_free_loopback_socket(host: str = DEFAULT_DASHBOARD_HOST) -> tuple[socket.socket, int]:
    """Bind a TCP socket on an ephemeral free loopback port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, 0))
        sock.listen(128)
        port = int(sock.getsockname()[1])
        return sock, port
    except OSError as exc:
        sock.close()
        raise CLIError(
            f"Cannot bind SpecTrace desktop server to {host}:0 ({exc.strerror or type(exc).__name__}).",
            ExitCode.PROVIDER_OR_EXECUTION_ERROR,
        ) from exc


def handle_desktop(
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
    """Launch the existing SpecTrace dashboard inside a pywebview window."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=False,
        cwd=cwd,
    )

    try:
        import webview
    except ImportError as exc:
        raise CLIError(
            "pywebview is required to launch the SpecTrace desktop window.",
            ExitCode.PROVIDER_OR_EXECUTION_ERROR,
            hint='Install desktop support with: pip install ".[desktop]" (or: pip install pywebview).',
        ) from exc

    try:
        import uvicorn
    except ImportError as exc:
        raise CLIError(
            "Uvicorn is required to launch the SpecTrace desktop server.",
            ExitCode.PROVIDER_OR_EXECUTION_ERROR,
            hint="Install SpecTrace runtime dependencies with 'pip install .'.",
        ) from exc

    app = create_dashboard_app(
        default_project_root=project_path,
        project_service=project_service,
        requirement_service=requirement_service,
        verification_service=verification_service,
        code_intel_service=code_intel_service,
        candidate_service=candidate_service,
        coverage_service=coverage_service,
        report_service=report_service,
    )

    sock, port = _bind_free_loopback_socket(DEFAULT_DASHBOARD_HOST)
    config = uvicorn.Config(
        app,
        host=DEFAULT_DASHBOARD_HOST,
        port=port,
        log_level="warning",
    )
    server = uvicorn.Server(config)
    server_errors: list[BaseException] = []

    def _run_server() -> None:
        try:
            server.run(sockets=[sock])
        except BaseException as exc:  # pragma: no cover - defensive thread capture
            server_errors.append(exc)

    thread = threading.Thread(target=_run_server, name="spectrace-desktop-server", daemon=True)
    thread.start()

    try:
        deadline = time.monotonic() + _SERVER_START_TIMEOUT_S
        while not server.started:
            if not thread.is_alive():
                detail = str(server_errors[0]) if server_errors else "server thread exited early"
                raise CLIError(
                    f"SpecTrace desktop server failed to start: {detail}",
                    ExitCode.PROVIDER_OR_EXECUTION_ERROR,
                )
            if time.monotonic() >= deadline:
                raise CLIError(
                    "Timed out waiting for the SpecTrace desktop server to start.",
                    ExitCode.PROVIDER_OR_EXECUTION_ERROR,
                )
            time.sleep(0.05)

        url = f"http://{DEFAULT_DASHBOARD_HOST}:{port}"
        output.heading("SpecTrace Desktop")
        output.field("URL", url)
        output.field("Bind Address", f"{DEFAULT_DASHBOARD_HOST} (loopback only)")
        output.field("Active Project", str(project_path) if project_path is not None else "(select in UI)")

        webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
        webview.settings["OPEN_DEVTOOLS_IN_DEBUG"] = False
        webview.settings["ALLOW_DOWNLOADS"] = True

        window = webview.create_window(
            DESKTOP_WINDOW_TITLE,
            url=url,
            js_api=None,
            width=1280,
            height=820,
            min_size=(960, 640),
        )
        if window is not None:
            def _on_closed() -> None:
                server.should_exit = True

            window.events.closed += _on_closed

        webview.start(debug=False, private_mode=True)
    finally:
        server.should_exit = True
        thread.join(timeout=_SERVER_STOP_TIMEOUT_S)
        try:
            sock.close()
        except OSError:
            pass

    return int(ExitCode.OK)
