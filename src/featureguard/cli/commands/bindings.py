"""Handlers for `featureguard bindings` commands (M8.6 Phase 5)."""

import argparse
import json
from pathlib import Path

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.guidance import GuidanceStep, serialize_guidance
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
        raise CLIError(
            f"Bindings file not found: {file_arg}",
            ExitCode.INVALID_USAGE,
            hint="Check the path, or generate a starter template with 'featureguard bindings init --candidate <name> --out bindings.json'.",
        )
    try:
        loaded = json.loads(raw_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CLIError(
            f"Invalid bindings JSON file: {exc}",
            ExitCode.INVALID_USAGE,
            hint="Check UTF-8 encoding and JSON syntax, or regenerate the template with 'featureguard bindings init'.",
        ) from exc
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

    bindings_map, _ = model_service.load_bindings(project_path, bindings_name)
    pending_count = sum(
        1 for b in bindings_map.values() if b.approval_status.value == "pending_approval"
    )
    rejected_count = sum(
        1 for b in bindings_map.values() if b.approval_status.value == "rejected"
    )
    approved_count = sum(
        1 for b in bindings_map.values() if b.approval_status.value == "approved"
    )

    import_steps: list[GuidanceStep] = []
    if rejected_count > 0:
        import_steps.append(
            GuidanceStep(
                priority="blocked",
                message=f"{rejected_count} binding(s) have status 'rejected' and will block verification.",
                command=f"featureguard bindings show {bindings_name}",
            )
        )
    if pending_count > 0:
        import_steps.append(
            GuidanceStep(
                priority="attention",
                message=(
                    f"{pending_count} binding(s) remain 'pending_approval'; verification is blocked "
                    "for those transitions until approved."
                ),
                command=f"featureguard bindings show {bindings_name}",
                reason="Edit the bindings JSON (set real endpoints and 'approval_status': 'approved') and re-import with --overwrite.",
            )
        )
    elif rejected_count == 0 and approved_count == count and count > 0:
        import_steps.append(
            GuidanceStep(
                priority="info",
                message="All imported bindings are approved; ready for verification.",
                command=f"featureguard verify --bindings {bindings_name} --target <url>",
            )
        )

    if output.json_mode:
        output.emit_json(
            {
                "status": "saved",
                "bindings_name": bindings_name,
                "binding_count": count,
                "approved_count": approved_count,
                "pending_count": pending_count,
                "rejected_count": rejected_count,
                "has_initial_setup": has_setup,
                "path": str(saved_path),
                "next_steps": serialize_guidance(import_steps),
            }
        )
    else:
        output.heading("ActionBindings Saved")
        output.status_line("ok", f"Saved {count} binding(s) as '{bindings_name}'.")
        output.field("Has Initial Setup", has_setup)
        output.field("Path", saved_path)
        output.emit_guidance(import_steps)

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


def handle_bindings_init(
    args: argparse.Namespace,
    *,
    model_service: ModelReviewService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Generate an unapproved ActionBinding JSON template from a candidate model."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    candidate_name: str = args.candidate_name
    out_arg: str = args.output_path
    raw_out = Path(out_arg)
    out_path = raw_out if (raw_out.is_absolute() or cwd is None) else (cwd / raw_out)
    overwrite = bool(getattr(args, "overwrite", False))

    result = model_service.export_bindings_template(
        project_path,
        candidate_name,
        out_path,
        overwrite=overwrite,
    )

    init_steps = [
        GuidanceStep(
            priority="attention",
            message=(
                "Template contains '/TODO/<transition_id>' placeholders and 'pending_approval' "
                "status; it is not immediately executable."
            ),
            command=f"featureguard bindings import --file {result['output_path']} --name bindings",
            reason="Replace placeholders with real HTTP methods/paths (never plaintext secrets) before importing.",
        )
    ]

    if output.json_mode:
        output.emit_json({"status": "exported", **result, "next_steps": serialize_guidance(init_steps)})
    else:
        output.heading("ActionBindings Template Generated")
        output.status_line(
            "ok",
            f"Wrote {result['transition_count']} pending binding(s) for '{candidate_name}' to {result['output_path']}.",
        )
        output.field("Candidate ID", result["candidate_id"])
        output.field("Candidate Version", result["candidate_version"])
        output.field("Approval Status", result["approval_status"])
        output.emit_guidance(init_steps)

    return int(ExitCode.OK)
