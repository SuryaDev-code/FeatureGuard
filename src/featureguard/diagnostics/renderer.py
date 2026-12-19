"""Deterministic JSON and Markdown renderers for M11.4 DiagnosticWorkflow."""

from __future__ import annotations

from typing import Any

from featureguard.diagnostics.workflow import DiagnosticWorkflow


def serialize_diagnostic_workflow(workflow: DiagnosticWorkflow) -> dict[str, Any]:
    """Serialize a ``DiagnosticWorkflow`` to a versioned, deterministic JSON dict."""
    if not isinstance(workflow, DiagnosticWorkflow):
        raise ValueError("workflow must be a DiagnosticWorkflow instance.")
    return workflow.to_dict()


def render_diagnostic_workflow_markdown(workflow: DiagnosticWorkflow) -> str:
    """Render a developer-facing, strictly advisory Markdown diagnostic workflow."""
    if not isinstance(workflow, DiagnosticWorkflow):
        raise ValueError("workflow must be a DiagnosticWorkflow instance.")

    lines: list[str] = [
        "# FeatureGuard Diagnostic Workflow (Advisory)",
        "",
        "> This investigation guide is strictly advisory. M4 remains the sole authority for",
        "> verification verdicts. FeatureGuard does not automatically repair source code",
        "> or rerun candidate applications.",
        "",
        "## Summary",
        f"- Workflow ID: `{workflow.workflow_id}`",
        f"- Schema Version: `{workflow.schema_version}`",
        f"- Workflow Fingerprint: `{workflow.workflow_sha256}`",
        f"- Failure Case ID: `{workflow.failure_case_id}`",
        f"- Localization Report ID: `{workflow.localization_id}`",
        f"- Complete: `{workflow.is_complete}`",
        f"- Truncated: `{workflow.truncated}`",
        f"- Total Steps: {len(workflow.steps)}",
        "",
        "## Ordered Investigation Steps",
        "",
    ]

    for step in workflow.steps:
        opt_tag = " *(optional)*" if step.optional else ""
        lines.append(f"### {step.order}. {step.title}{opt_tag}")
        lines.append(f"- Step ID: `{step.step_id}`")
        lines.append(f"- Kind: `{step.kind.value}`")
        lines.append(f"- Requirement: `{step.requirement_id}`")
        if step.relative_path:
            loc = f"{step.relative_path}:{step.line_start}" if step.line_start else step.relative_path
            lines.append(f"- Location: `{loc}`")
        lines.append(f"- Instruction: {step.instruction}")
        if step.related_candidate_ids:
            lines.append(
                f"- Candidates: {', '.join(f'`{cid}`' for cid in step.related_candidate_ids)}"
            )
        lines.append(f"- Evidence Refs: {', '.join(f'`{ref}`' for ref in step.evidence_refs)}")
        if step.uncertainty:
            lines.append(f"- Uncertainty / Limitation: {step.uncertainty}")
        lines.append("")

    lines.append("## Diagnostics and Limitations")
    if workflow.diagnostics:
        for diag in workflow.diagnostics:
            req_tag = f" (`{diag.requirement_id}`)" if diag.requirement_id else ""
            lines.append(f"- `{diag.code}`{req_tag}: {diag.message}")
    else:
        lines.append("- None recorded during workflow generation.")
    lines.append("")

    return "\n".join(lines)
