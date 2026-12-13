"""Handlers for `featureguard report` commands (M8.5)."""

import argparse
from pathlib import Path

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.services import ReportService


def handle_report_export(
    args: argparse.Namespace,
    *,
    report_service: ReportService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Export a sanitized JSON or Markdown verification report."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    run_id: str = args.run_id
    fmt: str = str(args.report_format).strip().lower()
    out_arg: str | None = getattr(args, "output_path", None)
    overwrite = bool(getattr(args, "overwrite", False))

    if fmt == "json":
        exported_path = report_service.export_run_json(
            project_path,
            run_id,
            output_path=out_arg,
            overwrite=overwrite,
        )
    elif fmt in ("markdown", "md"):
        exported_path, _ = report_service.export_run_markdown(
            project_path,
            run_id,
            output_path=out_arg,
            overwrite=overwrite,
        )
        fmt = "markdown"
    else:
        raise CLIError(
            f"Unsupported report format {fmt!r}; expected 'json' or 'markdown'.",
            ExitCode.INVALID_USAGE,
        )

    if output.json_mode:
        output.emit_json(
            {
                "status": "exported",
                "run_id": run_id,
                "format": fmt,
                "output_path": str(exported_path),
            }
        )
    else:
        output.heading("Report Exported")
        output.status_line("ok", f"Exported {fmt} report for '{run_id}'.")
        output.field("Output Path", exported_path)

    return int(ExitCode.OK)
