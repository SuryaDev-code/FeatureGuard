"""Testable CLI entry point for FeatureGuard (M8.3)."""

from collections.abc import Callable, Sequence
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import sys
from typing import TextIO

from featureguard.cli.commands import (
    handle_bindings_import,
    handle_bindings_init,
    handle_bindings_show,
    handle_candidate_create,
    handle_candidate_export,
    handle_candidate_import,
    handle_candidate_link_spec,
    handle_candidate_list,
    handle_candidate_set_env,
    handle_candidate_show,
    handle_candidate_unset_env,
    handle_candidate_validate,
    handle_code_analyze,
    handle_code_evidence,
    handle_code_export,
    handle_code_inspect,
    handle_code_trace,
    handle_contract,
    handle_coverage_analyze,
    handle_dashboard,
    handle_desktop,
    handle_checks,
    handle_mapping,
    handle_config_init,
    handle_config_show,
    handle_config_validate,
    handle_diagnose_capture,
    handle_diagnose_compare,
    handle_diagnose_list,
    handle_diagnose_localize,
    handle_diagnose_prepare_reproduction,
    handle_diagnose_show,
    handle_diagnose_workflow,
    handle_doctor,
    handle_init,
    handle_knowledge_candidates,
    handle_knowledge_deprecate,
    handle_knowledge_history,
    handle_knowledge_list,
    handle_knowledge_promote,
    handle_knowledge_revoke,
    handle_knowledge_search,
    handle_knowledge_show,
    handle_knowledge_validate,
    handle_model_approve,
    handle_model_generate,
    handle_model_inspect,
    handle_project_info,
    handle_project_validate,
    handle_report_export,
    handle_requirements_analyze,
    handle_requirements_list,
    handle_requirements_review,
    handle_requirements_show,
    handle_runs_diff,
    handle_runs_list,
    handle_runs_show,
    handle_verify,
)
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.cli.parser import build_parser
from featureguard.llm.base import LLMProvider
from featureguard.services import (
    BindingBridgeService,
    CandidateService,
    CodeIntelService,
    ContractService,
    CoverageService,
    DiagnosticsService,
    DoctorService,
    KnowledgeService,
    KnowledgeValidationService,
    ModelReviewService,
    ProjectService,
    ReportService,
    RequirementReviewService,
    ServiceApprovalError,
    ServiceError,
    ServiceExecutionError,
    ServiceNotFoundError,
    ServiceSerializationError,
    ServiceValidationError,
    StatelessChecksService,
    VerificationDiffService,
    VerificationService,
)


def _derive_service_error_hint(exc: ServiceError, msg: str) -> str | None:
    lower = msg.lower()
    if isinstance(exc, ServiceNotFoundError):
        if "not a featureguard project" in lower or "featureguard.json" in lower:
            return "Run 'featureguard init <name>' to create a workspace, or pass --project-path <dir>."
        if "candidate model" in lower:
            return "Run 'featureguard model generate --ai' first, or check artifacts with 'featureguard project info'."
        if "specification" in lower or "spec " in lower:
            return "Run 'featureguard requirements analyze' first, or list specs with 'featureguard requirements list'."
        if "bindings artifact" in lower:
            return (
                "Generate a template with 'featureguard bindings init --candidate <name> --out bindings.json' "
                "or import one with 'featureguard bindings import --file <path>'."
            )
        if "approval record" in lower:
            return "Review and approve the candidate with 'featureguard model approve <candidate> --reviewer <id>'."
        if "run" in lower:
            return "List available verification runs with 'featureguard runs list'."
        return None

    if isinstance(exc, ServiceApprovalError):
        if any(tok in lower for tok in ("candidate_version", "candidate_id", "stale", "fingerprint")):
            return (
                "Export a fresh assessment template for the current candidate version with "
                "'featureguard model approve <candidate> --export-template assessments.json --overwrite'."
            )
        if any(tok in lower for tok in ("element", "decision", "confirm", "unresolved")):
            return (
                "Review every element assessment ('confirm', 'reject', or 'unresolved') "
                "and submit with 'featureguard model approve <candidate> --reviewer <id>'."
            )
        return None

    if isinstance(exc, ServiceValidationError):
        if "already exists" in lower and "overwrite=false" in lower:
            return "Pass --overwrite to replace the existing file, or choose a different output path or name."
        if "already contains" in lower:
            return "Choose a new directory with --path <dir>, or inspect the existing workspace with 'featureguard project info'."
        if any(tok in lower for tok in ("config", "manifest", "schema_version")):
            return "Run 'featureguard config validate' or 'featureguard project validate' to inspect invalid fields."
        if any(tok in lower for tok in ("clarification", "ambiguities")):
            return (
                "Export open questions with 'featureguard requirements review --export-template clarifications.json' "
                "and submit answers with '--answer-file'."
            )
        if "bindings" in lower or "actionbinding" in lower:
            return (
                "Check bindings JSON structure (use '{{var}}' placeholders, never plaintext secrets) "
                "and re-run 'featureguard bindings import'."
            )
        return None

    if isinstance(exc, ServiceExecutionError):
        if any(tok in lower for tok in ("ollama", "provider", "11434")):
            return "Start local Ollama and run 'featureguard doctor --check-provider' to verify connectivity and model availability."
        if "dns" in lower or "resolve" in lower:
            return "Verify the target hostname is correct and resolvable from this machine."
        if any(tok in lower for tok in ("private", "loopback", "unsafe", "scheme", "ssrf")):
            return (
                "Use a valid http:// or https:// target URL; for trusted local/private hosts, "
                "pass --allow-private-network if appropriate."
            )
        if "timed out" in lower or "timeout" in lower:
            return "Verify the candidate application is responsive and not stalled."
        if any(tok in lower for tok in ("connection", "connect", "refused", "unreachable")):
            return "Verify the candidate application is running and reachable at the configured --target URL."
        return None

    return None


def _map_service_error(exc: ServiceError) -> CLIError:
    msg = str(exc)
    hint = _derive_service_error_hint(exc, msg)
    if isinstance(exc, (ServiceNotFoundError, ServiceSerializationError)):
        return CLIError(msg, ExitCode.PROJECT_INVALID, hint=hint)
    if isinstance(exc, ServiceApprovalError):
        return CLIError(msg, ExitCode.INVALID_USAGE, hint=hint)
    if isinstance(exc, ServiceValidationError):
        if "already contains" in msg or "already exists" in msg:
            return CLIError(msg, ExitCode.INVALID_USAGE, hint=hint)
        if "project_name" in msg:
            return CLIError(msg, ExitCode.INVALID_USAGE, hint=hint)
        return CLIError(msg, ExitCode.PROJECT_INVALID, hint=hint)
    if isinstance(exc, ServiceExecutionError):
        return CLIError(msg, ExitCode.PROVIDER_OR_EXECUTION_ERROR, hint=hint)
    return CLIError(msg, ExitCode.GENERAL_FAILURE, hint=hint)


def _emit_cli_error(
    output: OutputWriter,
    message: str,
    exit_code: ExitCode,
    hint: str | None = None,
) -> int:
    if output.json_mode:
        payload: dict[str, object] = {"error": message, "exit_code": int(exit_code)}
        if hint:
            payload["hint"] = hint
        output.emit_json(payload)
    else:
        output.error(message, hint=hint)
    return int(exit_code)


def main(
    argv: Sequence[str] | None = None,
    *,
    project_service: ProjectService | None = None,
    requirement_service: RequirementReviewService | None = None,
    model_service: ModelReviewService | None = None,
    verification_service: VerificationService | None = None,
    report_service: ReportService | None = None,
    doctor_service: DoctorService | None = None,
    code_intel_service: CodeIntelService | None = None,
    candidate_service: CandidateService | None = None,
    provider_factory: Callable[[], LLMProvider | None] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    stdin: TextIO | None = None,
    cwd: Path | None = None,
) -> int:
    """Run the FeatureGuard CLI and return a process exit code without calling sys.exit."""
    parser = build_parser()
    arg_list = list(argv) if argv is not None else None
    pre_json = bool(arg_list and "--json" in arg_list)
    output = OutputWriter(stdout=stdout, stderr=stderr, json_mode=pre_json)

    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr
    try:
        with redirect_stdout(out_stream), redirect_stderr(err_stream):
            args = parser.parse_args(arg_list)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else int(ExitCode.INVALID_USAGE)
    except KeyboardInterrupt:
        output.stderr_line("Interrupted.")
        return 130
    except CLIError as exc:
        output.error(exc.message)
        return int(exc.exit_code)

    output = OutputWriter(
        stdout=stdout,
        stderr=stderr,
        json_mode=bool(getattr(args, "json_output", False)),
    )

    proj_svc = project_service or ProjectService()
    req_svc = requirement_service or RequirementReviewService()
    mod_svc = model_service or ModelReviewService(req_svc)
    cand_svc = candidate_service or CandidateService()
    ver_svc = verification_service or VerificationService(req_svc, mod_svc, cand_svc)
    rep_svc = report_service or ReportService(ver_svc)
    doc_svc = doctor_service or DoctorService()
    code_svc = code_intel_service or CodeIntelService(req_svc)
    diag_svc = DiagnosticsService(
        verification_service=ver_svc,
        requirement_service=req_svc,
        candidate_service=cand_svc,
        model_service=mod_svc,
    )
    know_svc = KnowledgeService()
    know_val_svc = KnowledgeValidationService(knowledge_service=know_svc)
    cov_svc = CoverageService(requirement_service=req_svc, verification_service=ver_svc)
    diff_svc = VerificationDiffService(verification_service=ver_svc, coverage_service=cov_svc)
    ct_svc = ContractService()
    bridge_svc = BindingBridgeService(contract_service=ct_svc, model_service=mod_svc)
    checks_svc = StatelessChecksService(req_service=req_svc, model_service=mod_svc)

    try:
        if args.command == "init":
            return handle_init(args, project_service=proj_svc, output=output, cwd=cwd)
        if args.command == "project":
            subcmd = getattr(args, "project_command", None)
            if subcmd == "info":
                return handle_project_info(args, project_service=proj_svc, output=output, cwd=cwd)
            if subcmd == "validate":
                return handle_project_validate(
                    args, project_service=proj_svc, output=output, cwd=cwd
                )
            output.error("Missing project subcommand. Expected 'info' or 'validate'.")
            return int(ExitCode.INVALID_USAGE)
        if args.command == "doctor":
            return handle_doctor(
                args,
                doctor_service=doc_svc,
                output=output,
                provider_factory=provider_factory,
                cwd=cwd,
            )
        if args.command == "requirements":
            subcmd = getattr(args, "requirements_command", None)
            if subcmd == "analyze":
                return handle_requirements_analyze(
                    args,
                    project_service=proj_svc,
                    requirement_service=req_svc,
                    output=output,
                    provider_factory=provider_factory,
                    stdin=stdin,
                    cwd=cwd,
                )
            if subcmd == "list":
                return handle_requirements_list(
                    args, requirement_service=req_svc, output=output, cwd=cwd
                )
            if subcmd == "show":
                return handle_requirements_show(
                    args, requirement_service=req_svc, output=output, cwd=cwd
                )
            if subcmd == "review":
                return handle_requirements_review(
                    args,
                    requirement_service=req_svc,
                    output=output,
                    stdin=stdin,
                    cwd=cwd,
                )
            output.error(
                "Missing requirements subcommand. Expected 'analyze', 'list', 'show', or 'review'."
            )
            return int(ExitCode.INVALID_USAGE)
        if args.command == "model":
            subcmd = getattr(args, "model_command", None)
            if subcmd == "generate":
                return handle_model_generate(
                    args,
                    project_service=proj_svc,
                    model_service=mod_svc,
                    output=output,
                    provider_factory=provider_factory,
                    cwd=cwd,
                )
            if subcmd == "inspect":
                return handle_model_inspect(
                    args, model_service=mod_svc, output=output, cwd=cwd
                )
            if subcmd == "approve":
                return handle_model_approve(
                    args, model_service=mod_svc, output=output, stdin=stdin, cwd=cwd
                )
            output.error("Missing model subcommand. Expected 'generate', 'inspect', or 'approve'.")
            return int(ExitCode.INVALID_USAGE)
        if args.command == "verify":
            return handle_verify(
                args,
                project_service=proj_svc,
                verification_service=ver_svc,
                output=output,
                provider_factory=provider_factory,
                cwd=cwd,
            )
        if args.command == "runs":
            subcmd = getattr(args, "runs_command", None)
            if subcmd == "list":
                return handle_runs_list(
                    args, verification_service=ver_svc, output=output, cwd=cwd
                )
            if subcmd == "show":
                return handle_runs_show(
                    args,
                    verification_service=ver_svc,
                    report_service=rep_svc,
                    output=output,
                    cwd=cwd,
                )
            if subcmd == "diff":
                return handle_runs_diff(
                    args,
                    diff_service=diff_svc,
                    output=output,
                    cwd=cwd,
                )
            output.error("Missing runs subcommand. Expected 'list', 'show', or 'diff'.")
            return int(ExitCode.INVALID_USAGE)
        if args.command == "report":
            subcmd = getattr(args, "report_command", None)
            if subcmd == "export":
                return handle_report_export(
                    args, report_service=rep_svc, output=output, cwd=cwd
                )
            output.error("Missing report subcommand. Expected 'export'.")
            return int(ExitCode.INVALID_USAGE)
        if args.command == "bindings":
            subcmd = getattr(args, "bindings_command", None)
            if subcmd == "init":
                return handle_bindings_init(
                    args, model_service=mod_svc, output=output, cwd=cwd
                )
            if subcmd == "import":
                return handle_bindings_import(
                    args, model_service=mod_svc, output=output, cwd=cwd
                )
            if subcmd == "show":
                return handle_bindings_show(
                    args, model_service=mod_svc, output=output, cwd=cwd
                )
            output.error("Missing bindings subcommand. Expected 'init', 'import', or 'show'.")
            return int(ExitCode.INVALID_USAGE)
        if args.command == "config":
            subcmd = getattr(args, "config_command", None)
            if subcmd == "show":
                return handle_config_show(
                    args, project_service=proj_svc, output=output, cwd=cwd
                )
            if subcmd == "init":
                return handle_config_init(args, project_service=proj_svc, output=output)
            if subcmd == "validate":
                return handle_config_validate(
                    args, project_service=proj_svc, output=output, cwd=cwd
                )
            output.error("Missing config subcommand. Expected 'show', 'init', or 'validate'.")
            return int(ExitCode.INVALID_USAGE)
        if args.command == "code":
            subcmd = getattr(args, "code_command", None)
            if subcmd == "inspect":
                return handle_code_inspect(
                    args, code_service=code_svc, output=output, cwd=cwd
                )
            if subcmd == "trace":
                return handle_code_trace(
                    args, code_service=code_svc, output=output, cwd=cwd
                )
            if subcmd == "evidence":
                return handle_code_evidence(
                    args, code_service=code_svc, output=output, cwd=cwd
                )
            if subcmd == "export":
                return handle_code_export(
                    args, code_service=code_svc, output=output, cwd=cwd
                )
            if subcmd == "analyze":
                return handle_code_analyze(
                    args, code_service=code_svc, output=output, cwd=cwd
                )
            output.error(
                "Missing code subcommand. Expected 'inspect', 'trace', 'evidence', 'export', or 'analyze'."
            )
            return int(ExitCode.INVALID_USAGE)
        if args.command == "candidate":
            subcmd = getattr(args, "candidate_command", None)
            if subcmd == "create":
                return handle_candidate_create(args, candidate_service=cand_svc, output=output, cwd=cwd)
            if subcmd == "list":
                return handle_candidate_list(args, candidate_service=cand_svc, output=output, cwd=cwd)
            if subcmd == "show":
                return handle_candidate_show(args, candidate_service=cand_svc, output=output, cwd=cwd)
            if subcmd == "set-env":
                return handle_candidate_set_env(args, candidate_service=cand_svc, output=output, cwd=cwd)
            if subcmd == "unset-env":
                return handle_candidate_unset_env(args, candidate_service=cand_svc, output=output, cwd=cwd)
            if subcmd == "link-spec":
                return handle_candidate_link_spec(args, candidate_service=cand_svc, output=output, cwd=cwd)
            if subcmd == "validate":
                return handle_candidate_validate(args, candidate_service=cand_svc, output=output, cwd=cwd)
            if subcmd == "export":
                return handle_candidate_export(args, candidate_service=cand_svc, output=output, cwd=cwd)
            if subcmd == "import":
                return handle_candidate_import(args, candidate_service=cand_svc, output=output, cwd=cwd)
            output.error(
                "Missing candidate subcommand. Expected 'create', 'list', 'show', 'set-env', 'unset-env', 'link-spec', 'validate', 'export', or 'import'."
            )
            return int(ExitCode.INVALID_USAGE)
        if args.command == "diagnose":
            subcmd = getattr(args, "diagnose_command", None)
            if subcmd == "capture":
                return handle_diagnose_capture(args, diagnostics_service=diag_svc, output=output, cwd=cwd)
            if subcmd == "list":
                return handle_diagnose_list(args, diagnostics_service=diag_svc, output=output, cwd=cwd)
            if subcmd == "show":
                return handle_diagnose_show(args, diagnostics_service=diag_svc, output=output, cwd=cwd)
            if subcmd == "localize":
                return handle_diagnose_localize(args, diagnostics_service=diag_svc, output=output, cwd=cwd)
            if subcmd == "workflow":
                return handle_diagnose_workflow(args, diagnostics_service=diag_svc, output=output, cwd=cwd)
            if subcmd == "prepare-reproduction":
                return handle_diagnose_prepare_reproduction(args, diagnostics_service=diag_svc, output=output, cwd=cwd)
            if subcmd == "compare":
                return handle_diagnose_compare(args, diagnostics_service=diag_svc, output=output, cwd=cwd)
            output.error(
                "Missing diagnose subcommand. Expected 'capture', 'list', 'show', 'localize', 'workflow', 'prepare-reproduction', or 'compare'."
            )
            return int(ExitCode.INVALID_USAGE)
        if args.command == "knowledge":
            subcmd = getattr(args, "knowledge_command", None)
            if subcmd == "list":
                return handle_knowledge_list(args, knowledge_service=know_svc, output=output, cwd=cwd)
            if subcmd == "search":
                return handle_knowledge_search(args, knowledge_service=know_svc, output=output, cwd=cwd)
            if subcmd == "show":
                return handle_knowledge_show(args, knowledge_service=know_svc, output=output, cwd=cwd)
            if subcmd == "candidates":
                return handle_knowledge_candidates(args, knowledge_service=know_svc, output=output, cwd=cwd)
            if subcmd == "promote":
                return handle_knowledge_promote(args, knowledge_service=know_svc, output=output, cwd=cwd)
            if subcmd == "history":
                return handle_knowledge_history(args, knowledge_service=know_svc, output=output, cwd=cwd)
            if subcmd == "revoke":
                return handle_knowledge_revoke(args, knowledge_service=know_svc, output=output, cwd=cwd)
            if subcmd == "deprecate":
                return handle_knowledge_deprecate(args, knowledge_service=know_svc, output=output, cwd=cwd)
            if subcmd == "validate":
                return handle_knowledge_validate(args, validation_service=know_val_svc, output=output, cwd=cwd)
            output.error(
                "Missing knowledge subcommand. Expected 'list', 'search', 'show', 'candidates', 'promote', 'history', 'revoke', or 'deprecate'."
            )
            return int(ExitCode.INVALID_USAGE)
        if args.command == "coverage":
            subcmd = getattr(args, "coverage_command", None)
            if subcmd == "analyze":
                return handle_coverage_analyze(args, coverage_service=cov_svc, output=output, cwd=cwd)
            output.error("Missing coverage subcommand. Expected 'analyze'.")
            return int(ExitCode.INVALID_USAGE)
        if args.command == "dashboard":
            return handle_dashboard(
                args,
                project_service=proj_svc,
                requirement_service=req_svc,
                verification_service=ver_svc,
                code_intel_service=code_svc,
                candidate_service=cand_svc,
                coverage_service=cov_svc,
                report_service=rep_svc,
                output=output,
                cwd=cwd,
            )
        if args.command == "desktop":
            return handle_desktop(
                args,
                project_service=proj_svc,
                requirement_service=req_svc,
                verification_service=ver_svc,
                code_intel_service=code_svc,
                candidate_service=cand_svc,
                coverage_service=cov_svc,
                report_service=rep_svc,
                output=output,
                cwd=cwd,
            )
        if args.command == "contract":
            return handle_contract(
                args,
                contract_service=ct_svc,
                output=output,
                cwd=cwd,
            )
        if args.command == "mapping":
            return handle_mapping(
                args,
                bridge_service=bridge_svc,
                output=output,
                cwd=cwd,
            )
        if args.command == "checks":
            return handle_checks(
                args,
                checks_service=checks_svc,
                output=output,
                cwd=cwd,
            )

        parser.print_help(file=stdout)
        return int(ExitCode.INVALID_USAGE)
    except KeyboardInterrupt:
        output.stderr_line("Interrupted.")
        return 130
    except CLIError as exc:
        return _emit_cli_error(output, exc.message, exc.exit_code, exc.hint)
    except ServiceError as exc:
        mapped = _map_service_error(exc)
        return _emit_cli_error(output, mapped.message, mapped.exit_code, mapped.hint)
    except PermissionError:
        return _emit_cli_error(
            output,
            "Filesystem permission denied while accessing the project workspace.",
            ExitCode.PROVIDER_OR_EXECUTION_ERROR,
            "Check directory and file permissions, or run 'featureguard doctor' to inspect the workspace.",
        )
    except OSError as exc:
        return _emit_cli_error(
            output,
            f"Filesystem error: {type(exc).__name__}.",
            ExitCode.PROVIDER_OR_EXECUTION_ERROR,
            "Verify paths exist and are accessible, or run 'featureguard doctor' to inspect workspace health.",
        )
    except Exception as exc:
        return _emit_cli_error(
            output,
            f"Unexpected error ({type(exc).__name__}).",
            ExitCode.GENERAL_FAILURE,
        )
