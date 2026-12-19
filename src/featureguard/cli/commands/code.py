"""Handlers for `featureguard code` advisory static Code Intelligence CLI (M9.4B)."""

import argparse
from pathlib import Path
from typing import Any

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.guidance import GuidanceStep, serialize_guidance
from featureguard.cli.output import OutputWriter
from featureguard.services import CodeIntelService, CodeIntelServiceResult


def _resolve_cli_path(raw_arg: str, cwd: Path | None) -> Path:
    if not str(raw_arg).strip():
        raise CLIError("Path argument cannot be empty.", ExitCode.INVALID_USAGE)
    raw = Path(raw_arg)
    return raw if (raw.is_absolute() or cwd is None) else (cwd / raw)


def _load_or_scan(
    *,
    code_service: CodeIntelService,
    project_path: Path | None,
    analysis_name: str | None,
    source_arg: str | None,
    spec_name: str | None,
    cwd: Path | None,
) -> CodeIntelServiceResult:
    if analysis_name is not None and source_arg is not None:
        raise CLIError(
            "Pass either --analysis or --source, not both.",
            ExitCode.INVALID_USAGE,
            hint="Use --analysis <name> for a saved scan, or --source <dir> for a fresh scan.",
        )
    if analysis_name is not None:
        assert project_path is not None
        return code_service.load_analysis(project_path, analysis_name)
    if source_arg is not None:
        src_path = _resolve_cli_path(source_arg, cwd)
        return code_service.analyze_source(
            src_path,
            project_root=project_path,
            spec_name=spec_name,
        )
    raise CLIError(
        "Either --analysis <name> or --source <dir> is required.",
        ExitCode.INVALID_USAGE,
        hint="Run 'featureguard code inspect --source <dir> --save-as <name>' first, or pass --analysis <name>.",
    )


def handle_code_inspect(
    args: argparse.Namespace,
    *,
    code_service: CodeIntelService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Statically inspect a candidate Python source directory via CodeIntelService."""
    spec_name: str | None = getattr(args, "spec_name", None)
    save_as: str | None = getattr(args, "save_as", None)
    needs_workspace = spec_name is not None or save_as is not None

    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=needs_workspace,
        cwd=cwd,
    )
    src_path = _resolve_cli_path(args.source_dir, cwd)
    limit: int | None = getattr(args, "limit", None)
    if limit is not None and limit <= 0:
        raise CLIError("--limit must be a positive integer.", ExitCode.INVALID_USAGE)

    framework_filter: str | None = getattr(args, "framework", None)
    if framework_filter is not None:
        framework_filter = framework_filter.strip().lower()
    overwrite = bool(getattr(args, "overwrite", False))

    res = code_service.analyze_source(
        src_path,
        project_root=project_path,
        spec_name=spec_name,
        max_files=limit,
        save_as=save_as,
        overwrite=overwrite,
    )
    ev = res.result.evidence
    routes = [
        r
        for r in ev.routes
        if framework_filter is None or r.framework.value == framework_filter
    ]

    steps: list[GuidanceStep] = []
    if save_as is not None:
        if res.spec_id is not None:
            steps.append(
                GuidanceStep(
                    priority="info",
                    message=f"Saved advisory analysis '{save_as}'. Inspect traceability next.",
                    command=f"featureguard code trace --analysis {save_as}",
                )
            )
        if routes:
            steps.append(
                GuidanceStep(
                    priority="info",
                    message="Inspect bounded static evidence for a discovered route.",
                    command=f"featureguard code evidence {routes[0].route_id} --analysis {save_as}",
                )
            )
        steps.append(
            GuidanceStep(
                priority="info",
                message="Export an advisory Code Intelligence report.",
                command=f"featureguard code export --format markdown --analysis {save_as} --out code_report.md",
            )
        )
    else:
        steps.append(
            GuidanceStep(
                priority="info",
                message="Analysis was not saved; pass --save-as <name> in a workspace to inspect trace/evidence/export later.",
            )
        )

    if output.json_mode:
        output.emit_json(
            {
                "advisory": True,
                "authoritative_for_verdicts": False,
                "analysis_id": res.analysis_id,
                "source_root_label": res.source_root_label,
                "analyzed_at": res.analyzed_at.isoformat(),
                "saved": save_as is not None,
                "saved_artifact_name": res.saved_artifact_name,
                "spec_name": res.spec_name,
                "spec_id": res.spec_id,
                "truncated": ev.truncated,
                "snapshot_consistent": ev.snapshot_consistent,
                "counts": {
                    "files": len(ev.files),
                    "routes": len(routes),
                    "total_routes": len(ev.routes),
                    "symbols": len(ev.symbols),
                    "schemas": len(ev.schemas),
                    "dependencies": len(ev.dependencies),
                    "issues": len(ev.issues),
                    "traceability_links": len(res.result.traceability_links),
                    "unmapped_requirements": len(res.unmapped_requirement_ids),
                },
                "routes": [
                    {
                        "route_id": r.route_id,
                        "framework": r.framework.value,
                        "http_method": r.http_method,
                        "path": r.path,
                        "handler_qualified_name": r.handler_qualified_name,
                        "location": f"{r.location.relative_path}:{r.location.line_start}",
                    }
                    for r in routes
                ],
                "symbols": [
                    {
                        "symbol_id": s.symbol_id,
                        "kind": s.kind.value,
                        "qualified_name": s.qualified_name,
                        "location": f"{s.location.relative_path}:{s.location.line_start}",
                    }
                    for s in ev.symbols
                ],
                "schemas": [
                    {
                        "schema_id": sc.schema_id,
                        "name": sc.name,
                        "field_count": len(sc.fields),
                        "location": f"{sc.location.relative_path}:{sc.location.line_start}",
                    }
                    for sc in ev.schemas
                ],
                "dependencies": [
                    {
                        "source_module": d.source_module,
                        "target_module": d.target_module,
                        "is_internal": d.is_internal,
                        "kind": d.kind.value,
                    }
                    for d in ev.dependencies
                ],
                "issues": [
                    {
                        "relative_path": i.relative_path,
                        "code": i.code,
                        "severity": i.severity.value,
                        "message": i.message,
                    }
                    for i in ev.issues
                ],
                "next_steps": serialize_guidance(steps),
            }
        )
    else:
        output.heading("Advisory Code Intelligence Inspection (M5)")
        output.status_line(
            "info",
            "ADVISORY ONLY: Static AST/route analysis does not execute candidate code or establish M4 verdicts.",
        )
        output.field("Analysis ID", res.analysis_id)
        output.field("Source Label", res.source_root_label)
        output.field("Saved Artifact", res.saved_artifact_name or "(unsaved)")
        output.field("Files Scanned", len(ev.files))
        output.field("Routes Discovered", f"{len(routes)} (total={len(ev.routes)})")
        output.field("Symbols Discovered", len(ev.symbols))
        output.field("Schemas Discovered", len(ev.schemas))
        output.field("Import Dependencies", len(ev.dependencies))
        output.field("Truncated by Limits", ev.truncated)
        output.field("Snapshot Consistent", ev.snapshot_consistent)

        if routes:
            output.heading("Discovered Routes")
            for r in routes[:20]:
                output.status_line(
                    "ok" if r.framework.value != "unknown" else "warn",
                    f"{r.route_id}: [{r.framework.value}] {r.http_method} {r.path} -> "
                    f"{r.handler_qualified_name} ({r.location.relative_path}:{r.location.line_start})",
                )
        if ev.issues:
            output.heading("Scan Issues")
            for iss in ev.issues[:20]:
                output.status_line("warn", f"[{iss.code}] {iss.relative_path}: {iss.message}")
        output.emit_guidance(steps)

    return int(ExitCode.OK)


def handle_code_trace(
    args: argparse.Namespace,
    *,
    code_service: CodeIntelService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Display advisory requirement-to-code traceability and unmapped requirements."""
    analysis_name: str | None = getattr(args, "analysis_name", None)
    source_arg: str | None = getattr(args, "source_dir", None)
    spec_name: str | None = getattr(args, "spec_name", None)
    unmapped_only = bool(getattr(args, "unmapped_only", False))

    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    if source_arg is not None and spec_name is None:
        spec_name = "spec"

    res = _load_or_scan(
        code_service=code_service,
        project_path=project_path,
        analysis_name=analysis_name,
        source_arg=source_arg,
        spec_name=spec_name,
        cwd=cwd,
    )
    summary = code_service.summarize_traceability(res, project_root=project_path)
    if unmapped_only:
        summary = {**summary, "links": [], "unmapped_only": True}
    else:
        summary = {**summary, "unmapped_only": False}

    if output.json_mode:
        output.emit_json(summary)
    else:
        output.heading("Advisory Requirement Traceability (M5)")
        output.status_line("info", str(summary["note"]))
        output.field("Analysis ID", summary["analysis_id"])
        output.field("Specification", f"{summary['spec_name'] or '(none)'} ({summary['spec_id'] or 'N/A'})")

        if not unmapped_only:
            output.heading("Traceability Links (Advisory / Inferred)")
            links: list[dict[str, Any]] = summary["links"]
            if not links:
                output.status_line("info", "No static traceability links matched.")
            for link in links:
                title = f" ({link['requirement_title']})" if link.get("requirement_title") else ""
                loc = f" at {link['location']}" if link.get("location") else ""
                output.status_line(
                    "info",
                    f"{link['requirement_id']}{title} -> {link['target_kind']}:{link['target_id']}{loc} "
                    f"[strength={link['match_strength']}, origin={link['origin']}]",
                )

        output.heading("Unmapped Requirements (Advisory)")
        unmapped = summary["unmapped_requirements"]
        if not unmapped:
            output.status_line("ok", "All requirements had at least one advisory static match.")
        else:
            for item in unmapped:
                title = f": {item['title']}" if item.get("title") else ""
                output.status_line("warn", f"{item['requirement_id']}{title}")

    return int(ExitCode.OK)


def handle_code_evidence(
    args: argparse.Namespace,
    *,
    code_service: CodeIntelService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Display bounded static evidence for a route_id, symbol_id, or schema_id."""
    analysis_name: str | None = getattr(args, "analysis_name", None)
    source_arg: str | None = getattr(args, "source_dir", None)
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=(analysis_name is not None),
        cwd=cwd,
    )
    res = _load_or_scan(
        code_service=code_service,
        project_path=project_path,
        analysis_name=analysis_name,
        source_arg=source_arg,
        spec_name=None,
        cwd=cwd,
    )
    evidence = code_service.find_evidence(res.result, args.target_id)

    if output.json_mode:
        output.emit_json(evidence)
    else:
        output.heading(f"Advisory Code Evidence: {evidence['target_id']}")
        output.field("Target Kind", evidence["target_kind"])
        output.field("Origin", evidence["origin"])
        loc = evidence["location"]
        output.field("Location", f"{loc['relative_path']}:{loc['line_start']}-{loc['line_end']}")
        output.field("File SHA-256", loc["file_sha256"])
        if evidence["target_kind"] == "route":
            output.field("Framework", evidence["framework"])
            output.field("Endpoint", f"{evidence['http_method']} {evidence['path']}")
            output.field("Handler", evidence["handler_qualified_name"])
        elif evidence["target_kind"] == "symbol":
            output.field("Symbol Kind", evidence["kind"])
            output.field("Qualified Name", evidence["qualified_name"])
            output.field("Signature", evidence["signature"] or "(none)")
        elif evidence["target_kind"] == "schema":
            output.field("Schema Name", evidence["name"])
            output.field("Fields", len(evidence["fields"]))
        output.field("Bounded Excerpt", loc["excerpt"] or "(empty)")

    return int(ExitCode.OK)


def handle_code_export(
    args: argparse.Namespace,
    *,
    code_service: CodeIntelService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Export a previously persisted advisory Code Intelligence analysis to JSON or Markdown."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    fmt = str(args.report_format).strip().lower()
    analysis_name: str = args.analysis_name
    out_path = _resolve_cli_path(args.output_path, cwd)
    overwrite = bool(getattr(args, "overwrite", False))

    if fmt == "json":
        exported = code_service.export_analysis_json(
            project_path,
            analysis_name,
            out_path,
            overwrite=overwrite,
        )
    elif fmt in ("markdown", "md"):
        fmt = "markdown"
        exported, _ = code_service.export_analysis_markdown(
            project_path,
            analysis_name,
            out_path,
            overwrite=overwrite,
        )
    else:
        raise CLIError(
            f"Unsupported export format {fmt!r}; expected 'json' or 'markdown'.",
            ExitCode.INVALID_USAGE,
        )

    if output.json_mode:
        output.emit_json(
            {
                "status": "exported",
                "advisory": True,
                "analysis_name": analysis_name,
                "format": fmt,
                "output_path": str(exported),
            }
        )
    else:
        output.heading("Advisory Code Intelligence Report Exported")
        output.status_line("ok", f"Exported {fmt} advisory report for '{analysis_name}'.")
        output.field("Output Path", exported)

    return int(ExitCode.OK)


def handle_code_analyze(
    args: argparse.Namespace,
    *,
    code_service: CodeIntelService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Run shallow (default) or opt-in --deep advisory code analysis (M10.7)."""
    source_arg = getattr(args, "source_dir", None)
    if not source_arg:
        raise CLIError("--source is required for 'code analyze'.", ExitCode.INVALID_USAGE)
    source_path = _resolve_cli_path(source_arg, cwd)
    deep = bool(getattr(args, "deep", False))
    spec_name = getattr(args, "spec_name", None)
    save_as = getattr(args, "save_as", None)
    overwrite = bool(getattr(args, "overwrite", False))
    report_format = getattr(args, "report_format", None)
    out_arg = getattr(args, "output_path", None)
    has_proj_arg = getattr(args, "sub_project_path", None) or getattr(args, "global_project_path", None)
    project_path = (
        resolve_project_path(
            getattr(args, "global_project_path", None),
            getattr(args, "sub_project_path", None),
            cwd=cwd,
        )
        if (has_proj_arg or spec_name or save_as)
        else None
    )

    if not deep:
        res = code_service.analyze_source(
            source_path,
            project_root=project_path,
            spec_name=spec_name,
            save_as=save_as,
            overwrite=overwrite,
        )
        if output.json_mode:
            output.emit_json(
                {
                    "mode": "shallow",
                    "advisory": True,
                    "files": len(res.result.evidence.files),
                    "symbols": len(res.result.evidence.symbols),
                    "routes": len(res.result.evidence.routes),
                    "schemas": len(res.result.evidence.schemas),
                    "truncated": res.result.evidence.truncated,
                }
            )
        else:
            output.heading("Advisory Code Analysis (Shallow)")
            output.field("Files", len(res.result.evidence.files))
            output.field("Symbols", len(res.result.evidence.symbols))
            output.field("Routes", len(res.result.evidence.routes))
            output.field("Schemas", len(res.result.evidence.schemas))
            if res.result.evidence.truncated:
                output.status_line("warn", "Analysis was truncated by scanner limits.")
        return int(ExitCode.OK)

    deep_res = code_service.analyze_source_deep(
        source_path,
        project_root=project_path,
        spec_name=spec_name,
        save_as=save_as,
        overwrite=overwrite,
    )

    exported_path: str | None = None
    if out_arg:
        fmt = (report_format or "json").lower()
        target = _resolve_cli_path(out_arg, cwd)
        if fmt == "json":
            exported_path = str(
                code_service.export_deep_analysis_json(deep_res, target, overwrite=overwrite)
            )
        elif fmt in ("markdown", "md"):
            p, _ = code_service.export_deep_analysis_markdown(
                deep_res, target, overwrite=overwrite
            )
            exported_path = str(p)
        else:
            raise CLIError(
                f"Unsupported export format {fmt!r}; expected 'json' or 'markdown'.",
                ExitCode.INVALID_USAGE,
            )

    if output.json_mode:
        payload: dict[str, object] = {
            "mode": "deep",
            "advisory": True,
            "pipeline_version": deep_res.pipeline_version,
            "pipeline_sha256": deep_res.pipeline_sha256,
            "is_complete": deep_res.is_complete,
            "truncated": deep_res.truncated,
            "modules": len(deep_res.codebase_index.modules),
            "symbols": len(deep_res.codebase_index.symbols),
            "routes": len(deep_res.codebase_index.routes),
            "call_graph_edges": len(deep_res.call_graph.edges),
            "data_flow_nodes": len(deep_res.data_flow.nodes),
            "data_flow_edges": len(deep_res.data_flow.edges),
            "exec_path_summaries": len(deep_res.exec_paths.summaries),
            "exec_paths": deep_res.exec_paths.total_paths,
            "diagnostics": list(deep_res.diagnostics),
        }
        if exported_path is not None:
            payload["output_path"] = exported_path
        output.emit_json(payload)
    else:
        output.heading("Advisory Deep Code Intelligence Report")
        output.field("Pipeline Fingerprint", deep_res.pipeline_sha256)
        output.field("Modules", len(deep_res.codebase_index.modules))
        output.field("Symbols", len(deep_res.codebase_index.symbols))
        output.field("Routes", len(deep_res.codebase_index.routes))
        output.field("Call Graph Edges", len(deep_res.call_graph.edges))
        output.field("Data-Flow Nodes / Edges", f"{len(deep_res.data_flow.nodes)} / {len(deep_res.data_flow.edges)}")
        output.field("Execution-Path Summaries / Paths", f"{len(deep_res.exec_paths.summaries)} / {deep_res.exec_paths.total_paths}")
        output.field("Complete", deep_res.is_complete)
        output.field("Truncated", deep_res.truncated)
        if deep_res.truncated:
            output.status_line("warn", "Deep analysis was truncated by resource limits.")
        if not deep_res.is_complete:
            output.status_line("warn", "Deep analysis is incomplete; partial structural evidence returned.")
        if exported_path is not None:
            output.field("Exported Report", exported_path)
    return int(ExitCode.OK)
