"""Testable CLI entry point for FeatureGuard (M8.3)."""

from collections.abc import Callable, Sequence
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import sys
from typing import TextIO

from featureguard.cli.commands import (
    handle_bindings_import,
    handle_bindings_show,
    handle_doctor,
    handle_init,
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
    handle_runs_list,
    handle_runs_show,
    handle_verify,
)
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.cli.parser import build_parser
from featureguard.llm.base import LLMProvider
from featureguard.services import (
    DoctorService,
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
    VerificationService,
)


def _map_service_error(exc: ServiceError) -> CLIError:
    if isinstance(exc, (ServiceNotFoundError, ServiceSerializationError)):
        return CLIError(str(exc), ExitCode.PROJECT_INVALID)
    if isinstance(exc, ServiceApprovalError):
        return CLIError(str(exc), ExitCode.INVALID_USAGE)
    if isinstance(exc, ServiceValidationError):
        msg = str(exc)
        if "already contains" in msg or "already exists" in msg:
            return CLIError(msg, ExitCode.INVALID_USAGE)
        if "project_name" in msg:
            return CLIError(msg, ExitCode.INVALID_USAGE)
        return CLIError(msg, ExitCode.PROJECT_INVALID)
    if isinstance(exc, ServiceExecutionError):
        return CLIError(str(exc), ExitCode.PROVIDER_OR_EXECUTION_ERROR)
    return CLIError(str(exc), ExitCode.GENERAL_FAILURE)


def main(
    argv: Sequence[str] | None = None,
    *,
    project_service: ProjectService | None = None,
    requirement_service: RequirementReviewService | None = None,
    model_service: ModelReviewService | None = None,
    verification_service: VerificationService | None = None,
    report_service: ReportService | None = None,
    doctor_service: DoctorService | None = None,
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
    ver_svc = verification_service or VerificationService(req_svc, mod_svc)
    rep_svc = report_service or ReportService(ver_svc)
    doc_svc = doctor_service or DoctorService()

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
            output.error("Missing runs subcommand. Expected 'list' or 'show'.")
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
            if subcmd == "import":
                return handle_bindings_import(
                    args, model_service=mod_svc, output=output, cwd=cwd
                )
            if subcmd == "show":
                return handle_bindings_show(
                    args, model_service=mod_svc, output=output, cwd=cwd
                )
            output.error("Missing bindings subcommand. Expected 'import' or 'show'.")
            return int(ExitCode.INVALID_USAGE)

        parser.print_help(file=stdout)
        return int(ExitCode.INVALID_USAGE)
    except CLIError as exc:
        if output.json_mode:
            output.emit_json({"error": exc.message, "exit_code": int(exc.exit_code)})
        else:
            output.error(exc.message)
        return int(exc.exit_code)
    except ServiceError as exc:
        mapped = _map_service_error(exc)
        if output.json_mode:
            output.emit_json({"error": mapped.message, "exit_code": int(mapped.exit_code)})
        else:
            output.error(mapped.message)
        return int(mapped.exit_code)
    except PermissionError:
        msg = "Filesystem permission denied while accessing the project workspace."
        if output.json_mode:
            output.emit_json({"error": msg, "exit_code": int(ExitCode.PROVIDER_OR_EXECUTION_ERROR)})
        else:
            output.error(msg)
        return int(ExitCode.PROVIDER_OR_EXECUTION_ERROR)
    except OSError as exc:
        msg = f"Filesystem error: {type(exc).__name__}."
        if output.json_mode:
            output.emit_json({"error": msg, "exit_code": int(ExitCode.PROVIDER_OR_EXECUTION_ERROR)})
        else:
            output.error(msg)
        return int(ExitCode.PROVIDER_OR_EXECUTION_ERROR)
    except Exception as exc:
        msg = f"Unexpected error ({type(exc).__name__})."
        if output.json_mode:
            output.emit_json({"error": msg, "exit_code": int(ExitCode.GENERAL_FAILURE)})
        else:
            output.error(msg)
        return int(ExitCode.GENERAL_FAILURE)
