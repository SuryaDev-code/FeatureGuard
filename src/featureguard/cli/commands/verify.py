"""Handler for `featureguard verify` (M8.5)."""

import argparse
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.guidance import GuidanceStep, serialize_guidance
from featureguard.cli.output import OutputWriter
from featureguard.services import ProjectService, VerificationService, explain_verification_report
from featureguard.services.report_service import dedupe_diagnostics


def _sanitize_target_url(url: str | None) -> str | None:
    if url is None:
        return None
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port is not None else ""
    path = parts.path or ""
    if not parts.scheme or not host:
        return "<invalid-url>"
    return f"{parts.scheme}://{host}{port}{path}"


def handle_verify(
    args: argparse.Namespace,
    *,
    project_service: ProjectService,
    verification_service: VerificationService,
    output: OutputWriter,
    provider_factory: Callable[[], Any] | None = None,
    cwd: Path | None = None,
) -> int:
    """Execute unified verification workflow via VerificationService."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    target_url: str | None = getattr(args, "target_url", None)
    no_target = bool(getattr(args, "no_target", False))
    if target_url is not None and no_target:
        raise CLIError(
            "Cannot pass both --target and --no-target.",
            ExitCode.INVALID_USAGE,
            hint="Pass either --target <url> to test a live app, or --no-target to compile without HTTP execution.",
        )

    handle = project_service.open_project(project_path)
    candidate_config_name: str | None = getattr(args, "candidate_config_name", None)
    effective_url = None if no_target else (target_url or handle.config.target_base_url)
    if not no_target and not effective_url and candidate_config_name is None:
        raise CLIError(
            "No target application URL configured.",
            ExitCode.INVALID_USAGE,
            hint="Supply --target http://127.0.0.1:<port> for a locally running app, pass --no-target, or set target_base_url in featureguard.json.",
        )

    spec_name: str = getattr(args, "spec_name", "spec") or "spec"
    candidate_name: str = getattr(args, "candidate_name", "candidate_model") or "candidate_model"
    approval_name: str = getattr(args, "approval_name", "approval") or "approval"
    no_bindings = bool(getattr(args, "no_bindings", False))
    bindings_name: str | None = None if no_bindings else (getattr(args, "bindings_name", "bindings") or "bindings")
    setup_authorized = bool(getattr(args, "setup_authorized", False))
    allow_private = True if getattr(args, "allow_private_network", False) else None
    enable_explanation = bool(getattr(args, "explain", False))
    run_name: str | None = getattr(args, "run_id", None)
    overwrite = bool(getattr(args, "overwrite", False))
    model_override: str | None = getattr(args, "model", None)

    explainer_provider = None
    if enable_explanation:
        explainer_provider = (
            provider_factory()
            if provider_factory is not None
            else project_service.build_local_provider(project_path, model=model_override)
        )

    record = verification_service.run_verification(
        project_path,
        spec_name=spec_name,
        candidate_name=candidate_name,
        approval_name=approval_name,
        bindings_name=bindings_name,
        setup_authorized=setup_authorized,
        target_base_url=None if no_target else target_url,
        allow_private_network=allow_private,
        enable_explanation=enable_explanation,
        explainer_provider=explainer_provider,
        run_name=run_name,
        overwrite=overwrite,
        candidate_config_name=candidate_config_name,
    )

    safe_url = _sanitize_target_url(effective_url)
    report = record.verification_report
    overall_verdict = report.overall_verdict.value if report is not None else None
    explanation_available = bool(
        record.explanation_result is not None and record.explanation_result.explanation is not None
    )
    verdict_summary = explain_verification_report(record)

    diag_codes = {d.code for d in record.diagnostics}
    status_val = record.status.value
    verify_steps: list[GuidanceStep] = []
    if status_val == "completed" and overall_verdict == "pass":
        verify_steps.append(
            GuidanceStep(
                priority="info",
                message="Verification passed; inspect full details or export a report.",
                command=f"featureguard runs show {record.workflow_id}",
            )
        )
        verify_steps.append(
            GuidanceStep(
                priority="info",
                message="Export a sanitized Markdown or JSON report.",
                command=f"featureguard report export {record.workflow_id} --format markdown",
            )
        )
    elif status_val == "compiled_no_target":
        verify_steps.append(
            GuidanceStep(
                priority="info",
                message="Compiled and checked authority without HTTP execution (--no-target).",
                command=f"featureguard runs show {record.workflow_id}",
            )
        )
    elif "blocked" in status_val or any("UNAPPROVED" in code or "BLOCKED" in code for code in diag_codes):
        if "UNAPPROVED_ACTION_BINDING" in diag_codes:
            verify_steps.append(
                GuidanceStep(
                    priority="blocked",
                    message="Verification blocked by unapproved ActionBindings.",
                    command=f"featureguard bindings show {bindings_name or 'bindings'}",
                    reason="Approve bindings with real HTTP endpoints and re-import before verifying.",
                )
            )
        elif record.model_approval_verified is False:
            verify_steps.append(
                GuidanceStep(
                    priority="blocked",
                    message="Verification blocked because model approval is missing or invalid.",
                    command=f"featureguard model inspect {candidate_name} --approval-name {approval_name}",
                )
            )
        else:
            verify_steps.append(
                GuidanceStep(
                    priority="blocked",
                    message=f"Verification blocked (status={status_val}).",
                    command=f"featureguard runs show {record.workflow_id}",
                    reason="Resolve the reported diagnostics before re-running verification.",
                )
            )
    else:
        verify_steps.append(
            GuidanceStep(
                priority="attention",
                message=f"Verification finished with status '{status_val}' and verdict '{overall_verdict or 'none'}'.",
                command=f"featureguard runs show {record.workflow_id}",
                reason="Inspect requirement results and diagnostics to investigate failures or unverified items.",
            )
        )
        verify_steps.append(
            GuidanceStep(
                priority="info",
                message="Export a verification report for review.",
                command=f"featureguard report export {record.workflow_id} --format markdown",
            )
        )

    if output.json_mode:
        output.emit_json(
            {
                "run_id": record.workflow_id,
                "project_id": record.project_id,
                "spec_id": record.spec_id,
                "candidate_id": record.candidate_id,
                "candidate_version": record.candidate_version,
                "target_url": safe_url,
                "status": record.status.value,
                "model_approval_verified": record.model_approval_verified,
                "overall_verdict": overall_verdict,
                "requirement_results": (
                    [
                        {
                            "requirement_id": req.requirement_id,
                            "verdict": req.verdict.value,
                            "implementation_status": req.implementation_status.value,
                        }
                        for req in report.requirement_results
                    ]
                    if report is not None
                    else []
                ),
                "diagnostics": [
                    {
                        "code": d.code,  # type: ignore[attr-defined]
                        "severity": d.severity.value,  # type: ignore[attr-defined]
                        "module": d.module,  # type: ignore[attr-defined]
                        "message": d.message,  # type: ignore[attr-defined]
                        "count": count,
                    }
                    for d, count in dedupe_diagnostics(record.diagnostics)
                ],
                "explanation_requested": record.explanation_requested,
                "explanation_available": explanation_available,
                "verdict_summary": verdict_summary,
                "next_steps": serialize_guidance(verify_steps),
            }
        )
    else:
        output.heading("Verification Summary")
        output.field("Run ID", record.workflow_id)
        output.field("Project ID", record.project_id)
        output.field("Specification ID", record.spec_id or "(none)")
        output.field(
            "Candidate",
            f"{record.candidate_id} (v{record.candidate_version})"
            if record.candidate_id
            else "(none)",
        )
        output.field("Target URL", safe_url or "(no-target)")
        output.field("Workflow Status", record.status.value)
        output.field("Model Approval Verified", record.model_approval_verified)

        output.heading("AUTHORITATIVE VERIFICATION RESULTS (M4)")
        if report is None:
            output.status_line("warn", "No M4 verification report produced.")
            output.emit_verdict_summary(verdict_summary)
        else:
            verdict_level = "ok" if report.overall_verdict.value == "pass" else "fail"
            output.status_line(verdict_level, f"Overall Verdict: {report.overall_verdict.value}")
            output.emit_verdict_summary(verdict_summary)

        if record.diagnostics:
            output.heading("Diagnostics")
            for diag, count in dedupe_diagnostics(record.diagnostics):
                sev = diag.severity.value  # type: ignore[attr-defined]
                level = "fail" if sev == "error" else ("warn" if sev == "warning" else "info")
                suffix = f" (x{count})" if count > 1 else ""
                output.status_line(
                    level,
                    f"[{diag.module}:{diag.code}] {diag.message}{suffix}",  # type: ignore[attr-defined]
                )

        output.heading("AI-GENERATED EXPLANATION (Non-Authoritative)")
        if explanation_available:
            assert record.explanation_result is not None
            assert record.explanation_result.explanation is not None
            output.field("Summary", record.explanation_result.explanation.summary)
        elif record.explanation_requested and record.explanation_result is not None:
            output.status_line(
                "warn",
                f"Explanation unavailable ({record.explanation_result.diagnostic_code}): "
                f"{record.explanation_result.message}",
            )
        else:
            output.status_line("info", "Explanation not requested.")
        output.emit_guidance(verify_steps)

    if no_target and record.status.value == "compiled_no_target":
        return int(ExitCode.OK)
    if (
        record.status.value == "completed"
        and report is not None
        and report.overall_verdict.value == "pass"
    ):
        return int(ExitCode.OK)
    return int(ExitCode.GENERAL_FAILURE)
