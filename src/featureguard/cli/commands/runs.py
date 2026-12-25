"""Handlers for `featureguard runs` commands (M8.5)."""

import argparse
from pathlib import Path
from typing import Any

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.services import (
    ReportService,
    VerificationDiffService,
    VerificationService,
    explain_verification_report,
)


def handle_runs_list(
    args: argparse.Namespace,
    *,
    verification_service: VerificationService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """List persisted verification runs with strict deserialization."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    status_filter: str | None = getattr(args, "status_filter", None)
    spec_filter: str | None = getattr(args, "spec_id", None)

    artifacts = verification_service.list_runs(project_path)
    entries: list[dict[str, Any]] = []
    for item in artifacts:
        try:
            rec = verification_service.load_run(project_path, item.name)
            if status_filter and rec.status.value != status_filter:
                continue
            if spec_filter and rec.spec_id != spec_filter:
                continue
            verdict = (
                rec.verification_report.overall_verdict.value
                if rec.verification_report is not None
                else None
            )
            entries.append(
                {
                    "run_name": item.name,
                    "run_id": rec.workflow_id,
                    "workflow_id": rec.workflow_id,
                    "recorded_at": rec.recorded_at.isoformat(),
                    "spec_id": rec.spec_id,
                    "candidate_id": rec.candidate_id,
                    "status": rec.status.value,
                    "verdict": verdict,
                    "valid": True,
                }
            )
        except Exception as exc:
            entries.append(
                {
                    "run_name": item.name,
                    "run_id": None,
                    "workflow_id": None,
                    "recorded_at": None,
                    "spec_id": None,
                    "candidate_id": None,
                    "status": "corrupted",
                    "verdict": None,
                    "valid": False,
                    "error": str(exc),
                }
            )

    if output.json_mode:
        output.emit_json({"runs": entries})
    else:
        output.heading("Verification Runs")
        if not entries:
            output.status_line("info", "No verification runs found.")
        for entry in entries:
            if not entry["valid"]:
                output.status_line("fail", f"{entry['run_name']}: invalid ({entry['error']})")
                continue
            level = "ok" if entry["verdict"] == "pass" else "warn"
            output.status_line(
                level,
                f"{entry['run_name']} (workflow_id={entry['workflow_id']}) | "
                f"spec={entry['spec_id']} | candidate={entry['candidate_id']} | "
                f"status={entry['status']} | verdict={entry['verdict'] or 'N/A'} | "
                f"at={entry['recorded_at']}",
            )

    return int(ExitCode.OK)


def handle_runs_show(
    args: argparse.Namespace,
    *,
    verification_service: VerificationService,
    report_service: ReportService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Display full metadata, M4 verdict, diagnostics, explanation, and reports for a run."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    run_id: str = args.run_id
    rec = verification_service.load_run(project_path, run_id)
    all_reports = report_service.list_reports(project_path)
    matching_reports = [name for name in all_reports if name.startswith(run_id)]

    report = rec.verification_report
    exp = (
        rec.explanation_result.explanation
        if rec.explanation_result is not None
        else None
    )
    verdict_summary = explain_verification_report(rec)

    if output.json_mode:
        output.emit_json(
            {
                "run_id": rec.workflow_id,
                "project_id": rec.project_id,
                "recorded_at": rec.recorded_at.isoformat(),
                "spec_id": rec.spec_id,
                "candidate_id": rec.candidate_id,
                "candidate_version": rec.candidate_version,
                "status": rec.status.value,
                "model_approval_verified": rec.model_approval_verified,
                "verification_report": (
                    {
                        "report_id": report.report_id,
                        "overall_verdict": report.overall_verdict.value,
                        "requirement_results": [
                            {
                                "requirement_id": r.requirement_id,
                                "verdict": r.verdict.value,
                                "implementation_status": r.implementation_status.value,
                            }
                            for r in report.requirement_results
                        ],
                    }
                    if report is not None
                    else None
                ),
                "diagnostics": [
                    {
                        "code": d.code,
                        "severity": d.severity.value,
                        "module": d.module,
                        "message": d.message,
                    }
                    for d in rec.diagnostics
                ],
                "explanation": (
                    {
                        "authoritative": False,
                        "summary": exp.summary,
                        "recommended_investigations": list(exp.recommended_investigations),
                    }
                    if exp is not None
                    else None
                ),
                "available_reports": matching_reports,
                "verdict_summary": verdict_summary,
            }
        )
    else:
        output.heading(f"Run Details: {rec.workflow_id}")
        output.field("Project ID", rec.project_id)
        output.field("Recorded At", rec.recorded_at.isoformat())
        output.field("Specification ID", rec.spec_id or "(none)")
        output.field("Candidate", f"{rec.candidate_id} (v{rec.candidate_version})")
        output.field("Workflow Status", rec.status.value)
        output.field("Model Approval Verified", rec.model_approval_verified)

        output.heading("AUTHORITATIVE VERIFICATION RESULTS (M4)")
        if report is None:
            output.status_line("warn", "No M4 verification report recorded.")
            output.emit_verdict_summary(verdict_summary)
        else:
            output.field("Report ID", report.report_id)
            output.field("Overall Verdict", report.overall_verdict.value)
            output.emit_verdict_summary(verdict_summary)

        if rec.diagnostics:
            output.heading("Diagnostics")
            for d in rec.diagnostics:
                output.status_line("warn", f"[{d.module}:{d.code}] {d.message}")

        output.heading("AI-GENERATED EXPLANATION (Non-Authoritative)")
        if exp is None:
            output.status_line("info", "No explanation recorded.")
        else:
            output.field("Summary", exp.summary)
            for step in exp.recommended_investigations:
                output.line(f"  - {step}")

        output.heading("Available Report Artifacts")
        if not matching_reports:
            output.status_line("info", "No exported reports found for this run.")
        else:
            for name in matching_reports:
                output.field("Report", name)

    return int(ExitCode.OK)


def handle_runs_diff(
    args: argparse.Namespace,
    *,
    diff_service: VerificationDiffService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Display a read-only regression diff between two persisted verification runs."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    report = diff_service.diff_runs(
        project_path,
        args.baseline_run,
        args.candidate_run,
        spec_name=getattr(args, "spec_name", None),
    )
    data = report.to_dict()

    if output.json_mode:
        output.emit_json(data)
        return int(ExitCode.OK)

    ident = data["identity"]
    summary = data["summary"]
    output.heading("Verification Run Regression Diff (Read-Only)")
    output.field("Baseline Run", f"{args.baseline_run} ({ident['baseline_run_id']})")
    output.field("Candidate Run", f"{args.candidate_run} ({ident['candidate_run_id']})")
    output.field("Specification ID", ident["spec_id"] or "UNSPECIFIED")
    output.field("Inventories Comparable", data["inventories_comparable"])
    output.field("M19 Sidecars Available", data["sidecars_available"])
    output.field("M18 Coverage Available", data["coverage_available"])
    output.field("Report SHA-256", data["content_sha256"])

    output.heading("Verdict Transitions")
    if not data["verdict_diffs"]:
        output.status_line("info", "No requirement verdict records found.")
    for item in data["verdict_diffs"]:
        t = item["transition"]
        lvl = (
            "fail"
            if t == "pass_to_fail"
            else ("ok" if t == "fail_to_pass" else ("warn" if t in {"other_change", "unavailable"} else "info"))
        )
        output.status_line(
            lvl,
            f"{item['requirement_id']}: {item['baseline_verdict']} -> {item['candidate_verdict']} [{t}]",
        )

    output.heading("Assertion-Strength Transitions (M19)")
    strength_changes = [
        d for d in data["strength_diffs"] if d["transition"] != "unchanged"
    ]
    if not strength_changes:
        output.status_line("info", "No assertion-strength changes recorded.")
    for item in strength_changes:
        t = item["transition"]
        lvl = "fail" if t == "weaker" else ("ok" if t == "stronger" else "warn")
        output.status_line(
            lvl,
            f"{item['requirement_id']} / {item['assertion_id']}: "
            f"{item['baseline_strength']} -> {item['candidate_strength']} [{t}]",
        )

    output.heading("Coverage & Sufficiency Changes (M18)")
    cov_changes = [d for d in data["coverage_diffs"] if d["change"] != "unchanged"]
    if not cov_changes:
        output.status_line("info", "No coverage or sufficiency changes recorded.")
    for item in cov_changes:
        ch = item["change"]
        lvl = (
            "fail"
            if ch in {"coverage_lost", "sufficiency_lost"}
            else ("ok" if ch in {"newly_covered", "sufficiency_gained"} else "warn")
        )
        output.status_line(
            lvl,
            f"{item['requirement_id']}: status {item['baseline_status']} -> {item['candidate_status']}, "
            f"sufficiency {item['baseline_sufficiency']} -> {item['candidate_sufficiency']} [{ch}]",
        )

    output.heading("Summary Counts")
    output.field(
        "Verdicts",
        f"regressions={summary['verdict_regressions']}, "
        f"improvements={summary['verdict_improvements']}, "
        f"unchanged={summary['verdict_unchanged']}, "
        f"other={summary['verdict_other_changes']}, "
        f"new={summary['verdict_new']}, "
        f"removed={summary['verdict_removed']}, "
        f"unavailable={summary['verdict_unavailable']}",
    )
    output.field(
        "Strength",
        f"regressions={summary['strength_regressions']}, "
        f"improvements={summary['strength_improvements']}, "
        f"unchanged={summary['strength_unchanged']}, "
        f"new={summary['strength_new']}, "
        f"removed={summary['strength_removed']}, "
        f"unavailable={summary['strength_unavailable']}",
    )
    output.field(
        "Coverage",
        f"gains={summary['coverage_gains']}, "
        f"losses={summary['coverage_losses']}, "
        f"unchanged={summary['coverage_unchanged']}, "
        f"unavailable={summary['coverage_unavailable']}",
    )

    if data["warnings"]:
        output.heading("Warnings & Unavailable Evidence")
        for w in data["warnings"]:
            output.status_line("warn", w)

    return int(ExitCode.OK)
