"""Thin CLI handlers for ``featureguard checks`` (M24.1).

Calls ``StatelessChecksService`` only. Zero LLM calls, zero HTTP execution,
zero auto-approval, and no ``--overwrite`` flag.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.services import StatelessChecksService


def _resolve_file(raw: str, cwd: Path | None) -> Path:
    p = Path(raw)
    return p if (p.is_absolute() or cwd is None) else (cwd / p)


def handle_checks(
    args: argparse.Namespace,
    *,
    checks_service: StatelessChecksService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    sub = getattr(args, "checks_command", None)
    if sub == "template":
        return _handle_template(args, checks_service=checks_service, output=output, cwd=cwd)
    if sub == "build":
        return _handle_build(args, checks_service=checks_service, output=output, cwd=cwd)
    output.error("Missing checks subcommand. Expected 'template' or 'build'.")
    return int(ExitCode.INVALID_USAGE)


def _handle_template(
    args: argparse.Namespace,
    *,
    checks_service: StatelessChecksService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None
    out_path = _resolve_file(args.out_path, cwd)
    template = checks_service.export_template(
        proj,
        spec_name=args.spec_name,
        output_path=out_path,
    )
    if output.json_mode:
        output.emit_json(template)
    else:
        checkable = sum(1 for e in template["checks"] if e["checkable"])
        not_checkable = len(template["checks"]) - checkable
        output.heading(f"Checks Template Exported: {out_path.name}")
        output.field("Specification", f"{template['spec_name']} ({template['spec_id']})")
        output.field("Checkable", checkable)
        output.field("Not Checkable", not_checkable)
        output.status_line(
            "info",
            "Fill each entry ('check' or 'skip'), then run 'featureguard checks build --confirm'.",
        )
    return int(ExitCode.OK)


def _handle_build(
    args: argparse.Namespace,
    *,
    checks_service: StatelessChecksService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    if not bool(getattr(args, "confirm", False)):
        raise CLIError(
            "Building stateless checks requires explicit --confirm.",
            ExitCode.INVALID_USAGE,
            hint="Review every decision in the checks form file, then rerun with --confirm.",
        )
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None
    file_path = _resolve_file(args.file_path, cwd)
    bindings_out = _resolve_file(args.bindings_out, cwd)
    result = checks_service.build_checks(
        proj,
        spec_name=args.spec_name,
        file_path=file_path,
        reviewer_id=args.reviewer,
        confirm=True,
        candidate_name=args.candidate_name,
        bindings_name=args.bindings_name,
        bindings_out=bindings_out,
    )
    if output.json_mode:
        output.emit_json(result)
    else:
        output.heading("Stateless Checks Built (UNAPPROVED)")
        output.field("Candidate Model", f"{result['candidate_name']} ({result['candidate_id']})")
        output.field("Lifecycle State", result["lifecycle_state"])
        output.field("Bindings Artifact", f"{result['bindings_name']} (pending_approval)")
        output.field("Bindings Review File", result["bindings_out"])
        output.field("Checked", ", ".join(result["checked_requirement_ids"]))
        if result["skipped_requirement_ids"]:
            output.field("Skipped", ", ".join(result["skipped_requirement_ids"]))
        output.heading("Next Commands (Explicit Human Approvals Required)")
        for cmd in result["next_commands"]:
            output.status_line("info", cmd)
    return int(ExitCode.OK)
