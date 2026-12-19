"""Thin CLI handlers for ``featureguard coverage`` (M18.7)."""

from __future__ import annotations

import argparse
from pathlib import Path

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.coverage import CoverageLimits
from featureguard.services.coverage_service import CoverageService


def handle_coverage_analyze(
    args: argparse.Namespace,
    *,
    coverage_service: CoverageService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Handle ``featureguard coverage analyze``."""
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None
    fw_tags = tuple(t.strip() for t in (getattr(args, "framework", None) or "").split(",") if t.strip())
    max_gaps = getattr(args, "max_gaps", None)
    limits = CoverageLimits(max_gaps=max_gaps) if max_gaps is not None else None

    result = coverage_service.analyze(
        proj,
        spec_name=args.spec,
        run_name=args.run,
        source_root=getattr(args, "source", None),
        include_plan=bool(getattr(args, "include_plan", False)),
        use_memory=bool(getattr(args, "use_memory", False)),
        framework_tags=fw_tags,
        limits=limits,
    )

    if output.json_mode:
        output.emit_json(result.to_dict())
        return int(ExitCode.OK)

    m = result.matrix
    output.heading(f"Verification Coverage Analysis: {m.coverage_id} (Advisory Only)")
    output.field("Spec ID", m.spec_id)
    output.field("Run ID", m.run_id or "none")
    output.field("Assertion Metadata", result.assertion_meta_status.upper())
    output.heading(f"Requirements ({len(m.requirements)})")
    for req in m.requirements:
        output.field(
            req.requirement_id,
            f"M4 VERDICT: {req.m4_verdict.upper()} ({req.m4_implementation_status}) | "
            f"M18 SUFFICIENCY: {req.evidence_sufficiency.value.upper()} | "
            f"strengths(w={req.weak_assertion_count}, m={req.moderate_assertion_count}, s={req.strong_assertion_count})",
        )
        if req.advisory_note:
            output.status_line("info", f"  {req.advisory_note}")

    output.heading(f"Coverage Gaps ({len(result.classified_gaps)})")
    for g in result.classified_gaps:
        gd = g["gap"]
        output.field(gd["gap_id"], f"[{g['certainty'].upper()} | {gd['kind']}] {gd['description']}")

    if result.advisory_hints:
        output.heading(f"HISTORICAL KNOWLEDGE: ADVISORY ONLY ({len(result.advisory_hints)})")
        for h in result.advisory_hints:
            output.field(h["knowledge_id"], f"{h['display_label']} — {h['title']}")

    if result.warnings:
        output.heading("Warnings / Unavailable Artifacts")
        for w in result.warnings:
            output.status_line("warn", w)

    return int(ExitCode.OK)
