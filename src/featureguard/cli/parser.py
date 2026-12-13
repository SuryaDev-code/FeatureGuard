"""Standard-library argparse definitions for the FeatureGuard CLI (M8.3)."""

import argparse
from typing import NoReturn

from featureguard.cli.errors import CLIError, ExitCode


class _FeatureGuardArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises CLIError instead of printing tracebacks or exiting directly."""

    def error(self, message: str) -> NoReturn:
        raise CLIError(message, ExitCode.INVALID_USAGE)


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level FeatureGuard CLI parser."""
    parser = _FeatureGuardArgumentParser(
        prog="featureguard",
        description="FeatureGuard independent verification CLI.",
    )
    parser.add_argument(
        "--project-path",
        dest="global_project_path",
        default=None,
        help="Explicit path to a FeatureGuard project directory.",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    # featureguard init <name>
    init_parser = subparsers.add_parser(
        "init",
        help="Initialize a new FeatureGuard project workspace.",
    )
    init_parser.add_argument(
        "name",
        help="Human-readable project name.",
    )
    init_parser.add_argument(
        "--path",
        dest="target_path",
        default=None,
        help="Directory where the project should be initialized (defaults to ./<name>).",
    )
    init_parser.add_argument(
        "--description",
        dest="description",
        default=None,
        help="Optional short description of the project.",
    )

    # featureguard project {info, validate}
    project_parser = subparsers.add_parser(
        "project",
        help="Inspect or validate a FeatureGuard project workspace.",
    )
    project_subparsers = project_parser.add_subparsers(
        dest="project_command",
        metavar="SUBCOMMAND",
    )

    info_parser = project_subparsers.add_parser(
        "info",
        help="Display project metadata, directory status, and non-secret configuration.",
    )
    info_parser.add_argument(
        "--project-path",
        dest="sub_project_path",
        default=None,
        help="Explicit path to a FeatureGuard project directory.",
    )

    validate_parser = project_subparsers.add_parser(
        "validate",
        help="Validate project workspace layout, manifest, and configuration.",
    )
    validate_parser.add_argument(
        "--project-path",
        dest="sub_project_path",
        default=None,
        help="Explicit path to a FeatureGuard project directory.",
    )

    # featureguard doctor
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Run runtime, project, configuration, and optional provider diagnostics.",
    )
    doctor_parser.add_argument(
        "--project-path",
        dest="sub_project_path",
        default=None,
        help="Explicit path to a FeatureGuard project directory.",
    )
    doctor_parser.add_argument(
        "--check-provider",
        dest="check_provider",
        action="store_true",
        help="Explicitly check configured local LLM provider readiness.",
    )

    # featureguard requirements {analyze, list, show, review}
    req_parser = subparsers.add_parser(
        "requirements",
        help="Analyze, inspect, and clarify requirement specifications.",
    )
    req_subparsers = req_parser.add_subparsers(
        dest="requirements_command",
        metavar="SUBCOMMAND",
    )

    req_analyze = req_subparsers.add_parser(
        "analyze",
        help="Analyze natural-language requirements into a validated specification.",
    )
    req_analyze.add_argument("--project-path", dest="sub_project_path", default=None)
    req_analyze.add_argument("--file", dest="file_path", default=None, help="UTF-8 requirements file.")
    req_analyze.add_argument("--spec-name", dest="spec_name", default="spec")
    req_analyze.add_argument("--spec-id", dest="spec_id", default=None)
    req_analyze.add_argument("--model", dest="model", default=None)
    req_analyze.add_argument("--overwrite", action="store_true")

    req_list = req_subparsers.add_parser(
        "list",
        help="List saved requirement specifications.",
    )
    req_list.add_argument("--project-path", dest="sub_project_path", default=None)

    req_show = req_subparsers.add_parser(
        "show",
        help="Show detailed requirements, provenance, invariants, and clarifications.",
    )
    req_show.add_argument("spec_name", nargs="?", default="spec")
    req_show.add_argument("--project-path", dest="sub_project_path", default=None)

    req_review = req_subparsers.add_parser(
        "review",
        help="Review open ambiguities and submit clarifications.",
    )
    req_review.add_argument("spec_name", nargs="?", default="spec")
    req_review.add_argument("--project-path", dest="sub_project_path", default=None)
    req_review.add_argument("--answer-file", dest="answer_file", default=None)
    req_review.add_argument("--output-spec-name", dest="output_spec_name", default=None)
    req_review.add_argument("--overwrite", action="store_true")

    # featureguard model {generate, inspect, approve}
    model_parser = subparsers.add_parser(
        "model",
        help="Generate, inspect, and approve StateFlow models.",
    )
    model_subparsers = model_parser.add_subparsers(
        dest="model_command",
        metavar="SUBCOMMAND",
    )

    model_gen = model_subparsers.add_parser(
        "generate",
        help="Generate a deterministic StateModel or an AI-enriched candidate.",
    )
    model_gen.add_argument("spec_name", nargs="?", default="spec")
    model_gen.add_argument("--project-path", dest="sub_project_path", default=None)
    model_gen.add_argument("--ai", action="store_true", help="Run AI-assisted StateFlow enrichment.")
    model_gen.add_argument("--candidate-name", dest="candidate_name", default="candidate_model")
    model_gen.add_argument("--model", dest="model", default=None)
    model_gen.add_argument("--overwrite", action="store_true")

    model_inspect = model_subparsers.add_parser(
        "inspect",
        help="Inspect a persisted candidate model, provenance, and assessments.",
    )
    model_inspect.add_argument("candidate_name", nargs="?", default="candidate_model")
    model_inspect.add_argument("--project-path", dest="sub_project_path", default=None)
    model_inspect.add_argument("--spec-name", dest="spec_name", default="spec")
    model_inspect.add_argument("--approval-name", dest="approval_name", default=None)

    model_approve = model_subparsers.add_parser(
        "approve",
        help="Explicitly review element assessments and approve a candidate model.",
    )
    model_approve.add_argument("candidate_name", nargs="?", default="candidate_model")
    model_approve.add_argument("--project-path", dest="sub_project_path", default=None)
    model_approve.add_argument("--spec-name", dest="spec_name", default="spec")
    model_approve.add_argument("--approval-name", dest="approval_name", default="approval")
    model_approve.add_argument("--reviewer", required=True, help="Reviewer identifier.")
    model_approve.add_argument("--assessments-file", dest="assessments_file", default=None)
    model_approve.add_argument("--notes", default="")
    model_approve.add_argument("--overwrite", action="store_true")

    # featureguard verify
    verify_parser = subparsers.add_parser(
        "verify",
        help="Execute end-to-end verification using an approved candidate model.",
    )
    verify_parser.add_argument("--project-path", dest="sub_project_path", default=None)
    verify_parser.add_argument("--spec", dest="spec_name", default="spec")
    verify_parser.add_argument("--candidate", dest="candidate_name", default="candidate_model")
    verify_parser.add_argument("--approval", dest="approval_name", default="approval")
    verify_parser.add_argument("--bindings", dest="bindings_name", default="bindings")
    verify_parser.add_argument("--no-bindings", dest="no_bindings", action="store_true")
    verify_parser.add_argument("--target", dest="target_url", default=None)
    verify_parser.add_argument("--no-target", dest="no_target", action="store_true")
    verify_parser.add_argument("--setup-authorized", dest="setup_authorized", action="store_true")
    verify_parser.add_argument(
        "--allow-private-network",
        dest="allow_private_network",
        action="store_true",
    )
    verify_parser.add_argument("--explain", dest="explain", action="store_true")
    verify_parser.add_argument("--model", dest="model", default=None)
    verify_parser.add_argument("--run-id", dest="run_id", default=None)
    verify_parser.add_argument("--overwrite", action="store_true")

    # featureguard runs {list, show}
    runs_parser = subparsers.add_parser(
        "runs",
        help="List and inspect persisted verification runs.",
    )
    runs_subparsers = runs_parser.add_subparsers(
        dest="runs_command",
        metavar="SUBCOMMAND",
    )

    runs_list = runs_subparsers.add_parser(
        "list",
        help="List persisted verification runs.",
    )
    runs_list.add_argument("--project-path", dest="sub_project_path", default=None)
    runs_list.add_argument("--status", dest="status_filter", default=None)
    runs_list.add_argument("--spec-id", dest="spec_id", default=None)

    runs_show = runs_subparsers.add_parser(
        "show",
        help="Show detailed metadata, M4 verdict, diagnostics, and explanation for a run.",
    )
    runs_show.add_argument("run_id", help="Run identifier or filename.")
    runs_show.add_argument("--project-path", dest="sub_project_path", default=None)

    # featureguard report export <run_id> --format json|markdown
    report_parser = subparsers.add_parser(
        "report",
        help="Export sanitized verification reports.",
    )
    report_subparsers = report_parser.add_subparsers(
        dest="report_command",
        metavar="SUBCOMMAND",
    )

    report_export = report_subparsers.add_parser(
        "export",
        help="Export a verification run report in JSON or Markdown format.",
    )
    report_export.add_argument("run_id", help="Run identifier to export.")
    report_export.add_argument(
        "--format",
        dest="report_format",
        required=True,
        choices=["json", "markdown", "md"],
        help="Export format ('json' or 'markdown').",
    )
    report_export.add_argument("--out", dest="output_path", default=None)
    report_export.add_argument("--project-path", dest="sub_project_path", default=None)
    report_export.add_argument("--overwrite", action="store_true")

    # featureguard bindings {import, show}
    bindings_parser = subparsers.add_parser(
        "bindings",
        help="Import and inspect user-authored ActionBindings and InitialStateSetup.",
    )
    bindings_subparsers = bindings_parser.add_subparsers(
        dest="bindings_command",
        metavar="SUBCOMMAND",
    )

    bindings_import = bindings_subparsers.add_parser(
        "import",
        help="Validate and store user-authored ActionBindings from a JSON file.",
    )
    bindings_import.add_argument("--file", dest="file_path", required=True)
    bindings_import.add_argument("--name", dest="bindings_name", default="bindings")
    bindings_import.add_argument("--project-path", dest="sub_project_path", default=None)
    bindings_import.add_argument("--overwrite", action="store_true")

    bindings_show = bindings_subparsers.add_parser(
        "show",
        help="Display persisted ActionBindings and InitialStateSetup metadata.",
    )
    bindings_show.add_argument("bindings_name", nargs="?", default="bindings")
    bindings_show.add_argument("--project-path", dest="sub_project_path", default=None)

    return parser
