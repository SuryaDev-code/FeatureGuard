"""CLI handlers for ``featureguard diagnose`` (M11.6)."""

from __future__ import annotations

import argparse
from pathlib import Path

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.diagnostics import (
    render_diagnostic_workflow_markdown,
    serialize_diagnostic_workflow,
    serialize_failure_case,
)
from featureguard.services.diagnostics_service import DiagnosticsService


def _resolve_cli_path(raw_arg: str, cwd: Path | None) -> Path:
    if not str(raw_arg).strip():
        raise CLIError("Path argument cannot be empty.", ExitCode.INVALID_USAGE)
    raw = Path(raw_arg)
    return raw if (raw.is_absolute() or cwd is None) else (cwd / raw)


def _proj_path(args: argparse.Namespace, cwd: Path | None) -> Path:
    resolved = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        cwd=cwd,
    )
    assert resolved is not None
    return resolved


def handle_diagnose_capture(
    args: argparse.Namespace,
    *,
    diagnostics_service: DiagnosticsService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = _proj_path(args, cwd)
    case = diagnostics_service.capture_from_run(
        project_path,
        args.run_name,
        overwrite=bool(getattr(args, "overwrite", False)),
    )
    if output.json_mode:
        output.emit_json(serialize_failure_case(case))
    else:
        output.heading("Failure Case Captured (Advisory)")
        output.field("Failure Case ID", case.failure_case_id)
        output.field("Fingerprint", case.case_sha256)
        output.field("Failed Requirements", ", ".join(case.failed_requirement_ids) or "none")
        output.field("Inconclusive", ", ".join(case.inconclusive_requirement_ids) or "none")
        output.field("Missing Artifacts", ", ".join(case.missing_artifacts) or "none")
    return int(ExitCode.OK)


def handle_diagnose_list(
    args: argparse.Namespace,
    *,
    diagnostics_service: DiagnosticsService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = _proj_path(args, cwd)
    ids = diagnostics_service.list_failure_cases(project_path)
    if output.json_mode:
        output.emit_json({"failure_case_ids": list(ids), "count": len(ids)})
    else:
        output.heading("Persisted Failure Cases")
        if not ids:
            output.status_line("info", "No failure cases captured yet.")
        else:
            for fid in ids:
                output.field("Case", fid)
    return int(ExitCode.OK)


def handle_diagnose_show(
    args: argparse.Namespace,
    *,
    diagnostics_service: DiagnosticsService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = _proj_path(args, cwd)
    case = diagnostics_service.load_failure_case(project_path, args.failure_case_id)
    if output.json_mode:
        output.emit_json(serialize_failure_case(case))
    else:
        output.heading(f"Failure Case {case.failure_case_id}")
        output.field("Run Workflow ID", case.run_workflow_id)
        output.field("Fingerprint", case.case_sha256)
        output.field("Failed Requirements", ", ".join(case.failed_requirement_ids) or "none")
        output.field("Inconclusive", ", ".join(case.inconclusive_requirement_ids) or "none")
        output.field("Trace Available", case.trace_available)
        output.field("Missing Artifacts", ", ".join(case.missing_artifacts) or "none")
    return int(ExitCode.OK)


def handle_diagnose_localize(
    args: argparse.Namespace,
    *,
    diagnostics_service: DiagnosticsService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = _proj_path(args, cwd)
    source_path = _resolve_cli_path(args.source_dir, cwd) if getattr(args, "source_dir", None) else None
    report = diagnostics_service.localize(
        project_path,
        args.failure_case_id,
        source_root=source_path,
        spec_name=getattr(args, "spec_name", None),
        overwrite=bool(getattr(args, "overwrite", False)),
    )
    if output.json_mode:
        output.emit_json(report.to_dict())
    else:
        output.heading("Fault Localization Report (Advisory)")
        output.field("Localization ID", report.localization_id)
        output.field("Complete", report.is_complete)
        output.field("Truncated", report.truncated)
        for assess in report.assessments:
            counts: dict[str, int] = {}
            for gap in assess.gaps:
                key = gap.kind.value
                counts[key] = counts.get(key, 0) + 1
            gap_summary = (
                ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
                if counts
                else "none"
            )
            output.field(
                assess.requirement_id,
                f"{len(assess.candidates)} candidate(s), {len(assess.gaps)} gap(s) [{gap_summary}]",
            )
    return int(ExitCode.OK)


def handle_diagnose_workflow(
    args: argparse.Namespace,
    *,
    diagnostics_service: DiagnosticsService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = _proj_path(args, cwd)
    source_path = _resolve_cli_path(args.source_dir, cwd) if getattr(args, "source_dir", None) else None
    wf = diagnostics_service.build_workflow(
        project_path,
        args.failure_case_id,
        source_root=source_path,
        spec_name=getattr(args, "spec_name", None),
        overwrite=bool(getattr(args, "overwrite", False)),
    )
    advisory = None
    if getattr(args, "use_memory", False):
        q_text = " ".join(f"{s.title} {s.instruction}" for s in wf.steps[:8])
        advisory = diagnostics_service.retrieve_advisory_hints(
            project_path,
            args.failure_case_id,
            query_text=q_text,
        )

    if getattr(args, "output_path", None):
        fmt = (getattr(args, "report_format", None) or "markdown").lower()
        target = _resolve_cli_path(args.output_path, cwd)
        if fmt == "json":
            diagnostics_service.export_workflow_json(
                wf, target, overwrite=bool(getattr(args, "overwrite", False))
            )
        else:
            diagnostics_service.export_workflow_markdown(
                wf, target, overwrite=bool(getattr(args, "overwrite", False))
            )
    if output.json_mode:
        payload = serialize_diagnostic_workflow(wf)
        if advisory is not None:
            payload["historical_knowledge_advisory"] = advisory
        output.emit_json(payload)
    else:
        output.line(render_diagnostic_workflow_markdown(wf))
        if advisory is not None:
            output.heading(advisory["label"])
            output.field("Retrieval Status", advisory["status"])
            for scope_key in ("project_local", "shared"):
                for h in advisory[scope_key]:
                    output.field(
                        f"{h['scope']}:{h['knowledge_id']}",
                        f"[hypothesis | {h['confidence']} | score={h['score']}] {h['title']}",
                    )
            for warn in advisory["warnings"]:
                output.status_line("warn", warn)
    return int(ExitCode.OK)


def handle_diagnose_prepare_reproduction(
    args: argparse.Namespace,
    *,
    diagnostics_service: DiagnosticsService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = _proj_path(args, cwd)
    methods_raw = getattr(args, "methods", "GET") or "GET"
    methods = tuple(m.strip().upper() for m in methods_raw.split(",") if m.strip())
    req = diagnostics_service.prepare_reproduction_request(
        project_path,
        args.failure_case_id,
        target_base_url=args.target_url,
        http_methods=methods,
        candidate_config_name=getattr(args, "candidate_name", None),
        spec_name=getattr(args, "spec_name", None),
    )
    payload = {
        "request_id": req.request_id,
        "request_sha256": req.request_sha256,
        "failure_case_id": req.failure_case_id,
        "target_base_url": req.target_base_url,
        "http_methods": list(req.http_methods),
        "requires_explicit_approval": req.requires_explicit_approval,
        "executed": False,
    }
    if output.json_mode:
        output.emit_json(payload)
    else:
        output.heading("Reproduction Request Prepared (NOT Executed)")
        output.field("Request ID", req.request_id)
        output.field("Request Fingerprint", req.request_sha256)
        output.field("Requires Explicit Approval", req.requires_explicit_approval)
    return int(ExitCode.OK)


def handle_diagnose_compare(
    args: argparse.Namespace,
    *,
    diagnostics_service: DiagnosticsService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = _proj_path(args, cwd)
    cmp_rep = diagnostics_service.compare_runs(
        project_path,
        args.failure_case_id,
        args.original_run_name,
        args.new_run_name,
        overwrite=bool(getattr(args, "overwrite", False)),
    )
    if output.json_mode:
        output.emit_json(cmp_rep.to_dict())
    else:
        output.heading("Failure Run Comparison (M4 Authoritative)")
        output.field("Comparison ID", cmp_rep.comparison_id)
        output.field("Overall Status", cmp_rep.overall_status.value)
        output.field("Spec Compatible", cmp_rep.spec_compatible)
        output.field("Resolved", ", ".join(cmp_rep.resolved_requirement_ids) or "none")
        output.field("Persistent Failures", ", ".join(cmp_rep.persistent_failure_ids) or "none")
        output.field("Regressed", ", ".join(cmp_rep.regressed_requirement_ids) or "none")
    return int(ExitCode.OK)
