"""Thin CLI handlers for ``featureguard mapping`` (M22.5).

Calls ``BindingBridgeService`` only. Never modifies project bindings, never
executes HTTP requests, never launches candidate apps, and exposes no
``--overwrite`` flag.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.contracts import serialize_binding_mapping
from featureguard.services import BindingBridgeService


def _resolve_file(raw: str, cwd: Path | None) -> Path:
    p = Path(raw)
    return p if (p.is_absolute() or cwd is None) else (cwd / p)


def handle_mapping(
    args: argparse.Namespace,
    *,
    bridge_service: BindingBridgeService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    sub = getattr(args, "mapping_command", None)
    if sub == "template":
        return _handle_template(args, bridge_service=bridge_service, output=output, cwd=cwd)
    if sub == "record":
        return _handle_record(args, bridge_service=bridge_service, output=output, cwd=cwd)
    if sub == "show":
        return _handle_show(args, bridge_service=bridge_service, output=output, cwd=cwd)
    if sub == "export-drafts":
        return _handle_export_drafts(args, bridge_service=bridge_service, output=output, cwd=cwd)

    output.error(
        "Missing mapping subcommand. Expected 'template', 'record', 'show', or 'export-drafts'."
    )
    return int(ExitCode.INVALID_USAGE)


def _handle_template(
    args: argparse.Namespace,
    *,
    bridge_service: BindingBridgeService,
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
    template = bridge_service.export_mapping_template(
        proj,
        candidate_name=args.candidate_name,
        import_name=args.import_name,
        contract_name=args.contract_name,
        output_path=out_path,
    )
    if output.json_mode:
        output.emit_json(template)
    else:
        output.heading(f"Mapping Template Exported: {out_path.name}")
        output.field("Candidate", f"{template['candidate_id']} (v{template['candidate_version']})")
        output.field("Contract", f"{template['contract_id']}")
        output.field("Import Bundle", template["import_name"])
        output.field("Operations", len(template["operations"]))
        output.field("Transitions (unresolved)", len(template["decisions"]))
        output.status_line(
            "info",
            "Fill every transition decision ('mapped' or 'unmapped'), then run 'featureguard mapping record --confirm'.",
        )
    return int(ExitCode.OK)


def _handle_record(
    args: argparse.Namespace,
    *,
    bridge_service: BindingBridgeService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    if not bool(getattr(args, "confirm", False)):
        raise CLIError(
            "Recording a binding mapping requires explicit --confirm.",
            ExitCode.INVALID_USAGE,
            hint="Review every decision in the template file, then rerun with --confirm.",
        )
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None
    file_path = _resolve_file(args.file_path, cwd)
    record, _saved, warnings = bridge_service.record_mapping(
        proj,
        candidate_name=args.candidate_name,
        import_name=args.import_name,
        contract_name=args.contract_name,
        filled_template_path=file_path,
        reviewer_id=args.reviewer,
        record_name=args.record_name,
        confirm=True,
    )
    mapped = [d.transition_id for d in record.decisions if d.decision.value == "mapped"]
    unmapped = [d.transition_id for d in record.decisions if d.decision.value == "unmapped"]
    if output.json_mode:
        payload = serialize_binding_mapping(record)
        payload["saved_as"] = args.record_name
        payload["warnings"] = list(warnings)
        payload["unmapped_transition_ids"] = unmapped
        output.emit_json(payload)
    else:
        output.heading(f"Binding Mapping Record Saved: {args.record_name}")
        output.field("Reviewer (Attribution Only)", record.reviewer_id)
        output.field("Mapped Transitions", len(mapped))
        output.field("Unmapped Transitions", ", ".join(unmapped) if unmapped else "none")
        output.field("Content SHA-256", record.content_sha256())
        for w in warnings:
            output.status_line("warn", w)
        output.status_line(
            "info",
            "Next: run 'featureguard mapping export-drafts' to produce pending_approval ActionBinding drafts.",
        )
    return int(ExitCode.OK)


def _handle_show(
    args: argparse.Namespace,
    *,
    bridge_service: BindingBridgeService,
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
    record = bridge_service.load_mapping(proj, args.record_name)
    if output.json_mode:
        output.emit_json(serialize_binding_mapping(record))
    else:
        mapped = [d for d in record.decisions if d.decision.value == "mapped"]
        unmapped = [d.transition_id for d in record.decisions if d.decision.value == "unmapped"]
        output.heading(f"Binding Mapping Record: {args.record_name}")
        output.field("Candidate", f"{record.candidate_id} (v{record.candidate_version})")
        output.field("Contract ID", record.contract_id)
        output.field("Contract SHA-256", record.contract_sha256)
        output.field("Import Bundle", record.import_name)
        output.field("Reviewer (Attribution Only)", record.reviewer_id)
        output.field("Reviewed At", record.reviewed_at.isoformat())
        output.field("Content SHA-256", record.content_sha256())
        output.heading(f"Mapped ({len(mapped)})")
        for d in mapped:
            output.field(d.transition_id, f"-> {d.operation_id}")
        output.field("Unmapped Transitions", ", ".join(unmapped) if unmapped else "none")
    return int(ExitCode.OK)


def _handle_export_drafts(
    args: argparse.Namespace,
    *,
    bridge_service: BindingBridgeService,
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
    summary = bridge_service.export_binding_drafts(
        proj,
        record_name=args.mapping_name,
        candidate_name=args.candidate_name,
        contract_name=args.contract_name,
        output_path=out_path,
    )
    if output.json_mode:
        payload = dict(summary)
        payload["output_path"] = out_path.name
        output.emit_json(payload)
    else:
        output.heading(f"ActionBinding Drafts Exported: {out_path.name}")
        output.field("Approval Status", summary["approval_status"])
        output.field("Mapped Transitions", len(summary["mapped_transition_ids"]))
        unmapped = summary["unmapped_transition_ids"]
        output.field("Unmapped Transitions", ", ".join(unmapped) if unmapped else "none")
        for w in summary["warnings"]:
            output.status_line("warn", w)
        output.status_line(
            "info",
            "Drafts are pending_approval. Run 'featureguard bindings import --file <path>' "
            "and explicitly approve them before verification.",
        )
    return int(ExitCode.OK)
