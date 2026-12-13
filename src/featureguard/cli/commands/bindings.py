"""Handlers for `featureguard bindings` commands (M8.6 Phase 5)."""

import argparse
import json
from pathlib import Path

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.services import ModelReviewService


def handle_bindings_import(
    args: argparse.Namespace,
    *,
    model_service: ModelReviewService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Strictly validate and persist user-authored ActionBindings and optional setup."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    file_arg: str = args.file_path
    raw_path = Path(file_arg)
    if not raw_path.exists() or not raw_path.is_file():
        raise CLIError(f"Bindings file not found: {file_arg}", ExitCode.INVALID_USAGE)
    try:
        loaded = json.loads(raw_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CLIError(f"Invalid bindings JSON file: {exc}", ExitCode.INVALID_USAGE) from exc
    if not isinstance(loaded, dict):
        raise CLIError("Bindings file must contain a JSON object.", ExitCode.INVALID_USAGE)

    bindings_name: str = getattr(args, "bindings_name", "bindings") or "bindings"
    overwrite = bool(getattr(args, "overwrite", False))
    saved_path, count, has_setup = model_service.import_bindings_payload(
        project_path,
        loaded,
        bindings_name=bindings_name,
        overwrite=overwrite,
    )

    if output.json_mode:
        output.emit_json(
            {
                "status": "saved",
                "bindings_name": bindings_name,
                "binding_count": count,
                "has_initial_setup": has_setup,
                "path": str(saved_path),
            }
        )
    else:
        output.heading("ActionBindings Saved")
        output.status_line("ok", f"Saved {count} binding(s) as '{bindings_name}'.")
        output.field("Has Initial Setup", has_setup)
        output.field("Path", saved_path)

    return int(ExitCode.OK)


def handle_bindings_show(
    args: argparse.Namespace,
    *,
    model_service: ModelReviewService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Display persisted ActionBindings and InitialStateSetup without exposing secrets."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    bindings_name: str = getattr(args, "bindings_name", "bindings") or "bindings"
    bindings, setup = model_service.load_bindings(project_path, bindings_name)

    if output.json_mode:
        output.emit_json(
            {
                "bindings_name": bindings_name,
                "bindings": [
                    {
                        "transition_id": tid,
                        "method": b.method,
                        "path_template": b.path_template,
                        "origin": b.origin.value,
                        "approval_status": b.approval_status.value,
                        "header_names": sorted(b.headers.keys()),
                    }
                    for tid, b in sorted(bindings.items())
                ],
                "initial_setup": (
                    {
                        "setup_id": setup.setup_id,
                        "initial_value_count": len(setup.initial_values),
                        "setup_step_count": len(setup.setup_steps),
                        "observe_step_count": len(setup.observe_steps),
                    }
                    if setup is not None
                    else None
                ),
            }
        )
    else:
        output.heading(f"ActionBindings: {bindings_name}")
        for tid, b in sorted(bindings.items()):
            output.status_line(
                "ok" if b.approval_status.value == "approved" else "warn",
                f"{tid}: {b.method} {b.path_template} "
                f"(origin={b.origin.value}, approval={b.approval_status.value})",
            )
        if setup is not None:
            output.heading("InitialStateSetup")
            output.field("Setup ID", setup.setup_id)
            output.field("Initial Values", len(setup.initial_values))
            output.field("Setup Steps", len(setup.setup_steps))
            output.field("Observe Steps", len(setup.observe_steps))

    return int(ExitCode.OK)
