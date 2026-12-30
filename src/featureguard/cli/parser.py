"""Standard-library argparse definitions for the FeatureGuard CLI (M8.3)."""

import argparse
from typing import NoReturn

from featureguard import __version__
from featureguard.cli.errors import CLIError, ExitCode


class _FeatureGuardArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises CLIError instead of printing tracebacks or exiting directly."""

    def error(self, message: str) -> NoReturn:
        raise CLIError(message, ExitCode.INVALID_USAGE)


_RAW_HELP = argparse.RawDescriptionHelpFormatter
_PROJECT_PATH_HELP = (
    "Path to a FeatureGuard project directory (defaults to ./featureguard.json if present)."
)
_OVERWRITE_HELP = "Overwrite an existing artifact or output file (default: fail if it already exists)."


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level FeatureGuard CLI parser."""
    parser = _FeatureGuardArgumentParser(
        prog="featureguard",
        formatter_class=_RAW_HELP,
        description=(
            "FeatureGuard independent verification CLI.\n"
            "Derives expected behaviour from natural-language requirements (M3),\n"
            "models stateful transitions with explicit human approval (M6/M7),\n"
            "and verifies running REST applications via the Independent Oracle (M4).\n\n"
            "Typical workflow (run only the steps your workflow needs):\n"
            "  1. Initialize workspace:      featureguard init <name>\n"
            "  2. Check environment:         featureguard doctor [--check-provider]\n"
            "  3. Analyze & review reqs:     featureguard requirements analyze / review\n"
            "  4. Generate & approve model:  featureguard model generate --ai / approve\n"
            "  5. Prepare ActionBindings:    featureguard bindings init / import\n"
            "  6. Execute verification:      featureguard verify --target http://127.0.0.1:8000\n"
            "  7. Inspect & export results:  featureguard runs show <id> / report export <id>"
        ),
        epilog=(
            "Examples:\n"
            "  featureguard init OrdersDemo --path .\\OrdersDemo\n"
            "  featureguard --project-path .\\OrdersDemo doctor --check-provider\n"
            "  featureguard --project-path .\\OrdersDemo requirements analyze --file .\\reqs.txt\n"
            "  featureguard --project-path .\\OrdersDemo verify --target http://127.0.0.1:8000\n\n"
            "Run 'featureguard <command> --help' for subcommands, prerequisites, and examples."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--project-path",
        dest="global_project_path",
        default=None,
        help=_PROJECT_PATH_HELP,
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit machine-readable JSON output instead of formatted terminal text.",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    # featureguard init <name>
    init_parser = subparsers.add_parser(
        "init",
        formatter_class=_RAW_HELP,
        help="Initialize a new FeatureGuard project workspace.",
        description=(
            "Create a new FeatureGuard workspace directory with featureguard.json and\n"
            "artifact subdirectories (requirements, models, approvals, bindings, runs, reports)."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard init OrdersDemo\n"
            "  featureguard init OrdersDemo --path C:\\Projects\\OrdersDemo --description \"Orders API\""
        ),
    )
    init_parser.add_argument(
        "name",
        help="Human-readable project name.",
    )
    init_parser.add_argument(
        "--path",
        dest="target_path",
        default=None,
        help="Target directory for the project (defaults to ./<name>; refuses non-empty workspaces).",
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
        formatter_class=_RAW_HELP,
        help="Inspect or validate a FeatureGuard project workspace.",
        description="Inspect workspace metadata/configuration or validate layout integrity.",
        epilog=(
            "Examples:\n"
            "  featureguard project info\n"
            "  featureguard --project-path .\\OrdersDemo project validate"
        ),
    )
    project_subparsers = project_parser.add_subparsers(
        dest="project_command",
        metavar="SUBCOMMAND",
    )

    info_parser = project_subparsers.add_parser(
        "info",
        formatter_class=_RAW_HELP,
        help="Display project metadata, directory status, and non-secret configuration.",
        epilog="Example:\n  featureguard --project-path .\\OrdersDemo project info --json",
    )
    info_parser.add_argument(
        "--project-path",
        dest="sub_project_path",
        default=None,
        help=_PROJECT_PATH_HELP,
    )

    validate_parser = project_subparsers.add_parser(
        "validate",
        formatter_class=_RAW_HELP,
        help="Validate project workspace layout, manifest, and configuration.",
        epilog="Example:\n  featureguard --project-path .\\OrdersDemo project validate",
    )
    validate_parser.add_argument(
        "--project-path",
        dest="sub_project_path",
        default=None,
        help=_PROJECT_PATH_HELP,
    )

    # featureguard doctor
    doctor_parser = subparsers.add_parser(
        "doctor",
        formatter_class=_RAW_HELP,
        help="Run runtime, project, configuration, and optional provider diagnostics.",
        description=(
            "Check Python runtime, schema compatibility, optional workspace integrity,\n"
            "global configuration, and (with --check-provider) local Ollama readiness."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard doctor\n"
            "  featureguard --project-path .\\OrdersDemo doctor --check-provider"
        ),
    )
    doctor_parser.add_argument(
        "--project-path",
        dest="sub_project_path",
        default=None,
        help=_PROJECT_PATH_HELP,
    )
    doctor_parser.add_argument(
        "--check-provider",
        dest="check_provider",
        action="store_true",
        help="Check configured local Ollama server and model availability.",
    )

    # featureguard requirements {analyze, list, show, review}
    req_parser = subparsers.add_parser(
        "requirements",
        formatter_class=_RAW_HELP,
        help="Analyze, inspect, and clarify requirement specifications.",
        description=(
            "Extract grounded ExpectedBehaviourSpec artifacts from natural-language\n"
            "requirements (requires a local LLM for 'analyze') and resolve ambiguities."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard requirements analyze --file .\\reqs.txt\n"
            "  featureguard requirements list\n"
            "  featureguard requirements show spec\n"
            "  featureguard requirements review spec --export-template clarifications.json\n"
            "  featureguard requirements review spec --answer-file clarifications.json --overwrite"
        ),
    )
    req_subparsers = req_parser.add_subparsers(
        dest="requirements_command",
        metavar="SUBCOMMAND",
    )

    req_analyze = req_subparsers.add_parser(
        "analyze",
        formatter_class=_RAW_HELP,
        help="Analyze natural-language requirements into a validated specification.",
        description=(
            "Prerequisite: an initialized project workspace and a reachable local LLM provider.\n"
            "Reads requirements from --file (UTF-8) or stdin if --file is omitted."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard requirements analyze --file .\\reqs.txt\n"
            "  featureguard requirements analyze --file .\\reqs.txt --spec-name orders_v1 --overwrite"
        ),
    )
    req_analyze.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    req_analyze.add_argument(
        "--file",
        dest="file_path",
        default=None,
        help="Path to a UTF-8 requirements text file (reads from stdin if omitted).",
    )
    req_analyze.add_argument(
        "--spec-name",
        dest="spec_name",
        default="spec",
        help="Artifact name to save under requirements/ (default: spec).",
    )
    req_analyze.add_argument(
        "--spec-id",
        dest="spec_id",
        default=None,
        help="Optional explicit specification identifier (auto-generated if omitted).",
    )
    req_analyze.add_argument(
        "--model",
        dest="model",
        default=None,
        help="Override the configured local LLM model name for this run.",
    )
    req_analyze.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    req_list = req_subparsers.add_parser(
        "list",
        formatter_class=_RAW_HELP,
        help="List saved requirement specifications.",
        epilog="Example:\n  featureguard requirements list",
    )
    req_list.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    req_show = req_subparsers.add_parser(
        "show",
        formatter_class=_RAW_HELP,
        help="Show detailed requirements, provenance, invariants, and clarifications.",
        epilog="Example:\n  featureguard requirements show spec",
    )
    req_show.add_argument("spec_name", nargs="?", default="spec", help="Specification artifact name (default: spec).")
    req_show.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    req_review = req_subparsers.add_parser(
        "review",
        formatter_class=_RAW_HELP,
        help="Review open ambiguities and submit human clarifications.",
        description=(
            "Export a pending clarification template (--export-template) or apply human answers\n"
            "from --answer-file / interactive prompts. Never fabricates answers."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard requirements review spec --export-template clarifications.json\n"
            "  featureguard requirements review spec --answer-file clarifications.json --overwrite"
        ),
    )
    req_review.add_argument("spec_name", nargs="?", default="spec", help="Specification artifact name (default: spec).")
    req_review.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    req_review.add_argument(
        "--answer-file",
        dest="answer_file",
        default=None,
        help="JSON array file containing human clarification answers (required with --json).",
    )
    req_review.add_argument(
        "--export-template",
        dest="export_template",
        default=None,
        help="Write a pending clarification answer JSON template without fabricating answers.",
    )
    req_review.add_argument(
        "--output-spec-name",
        dest="output_spec_name",
        default=None,
        help="Optional target name for the clarified specification (defaults to overwriting <spec_name> with --overwrite).",
    )
    req_review.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    # featureguard model {generate, inspect, approve}
    model_parser = subparsers.add_parser(
        "model",
        formatter_class=_RAW_HELP,
        help="Generate, inspect, and approve StateFlow models.",
        description=(
            "Build deterministic StateModel skeletons or AI-enriched candidates.\n"
            "Important: AI-generated candidates start unapproved ('awaiting_review') and\n"
            "must pass explicit human review via 'featureguard model approve' before verification."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard model generate spec --ai --candidate-name candidate_model\n"
            "  featureguard model inspect candidate_model\n"
            "  featureguard model approve candidate_model --export-template assessments.json\n"
            "  featureguard model approve candidate_model --reviewer alice --assessments-file assessments.json"
        ),
    )
    model_subparsers = model_parser.add_subparsers(
        dest="model_command",
        metavar="SUBCOMMAND",
    )

    model_gen = model_subparsers.add_parser(
        "generate",
        formatter_class=_RAW_HELP,
        help="Generate a deterministic StateModel or an AI-enriched candidate.",
        description=(
            "Prerequisite: a saved specification from 'requirements analyze'.\n"
            "Without --ai, builds a deterministic skeleton. With --ai, proposes a candidate\n"
            "that remains unapproved until reviewed with 'featureguard model approve'."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard model generate spec\n"
            "  featureguard model generate spec --ai --candidate-name candidate_model --overwrite"
        ),
    )
    model_gen.add_argument("spec_name", nargs="?", default="spec", help="Specification artifact name (default: spec).")
    model_gen.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    model_gen.add_argument(
        "--ai",
        action="store_true",
        help="Run AI-assisted StateFlow enrichment (saved unapproved; requires 'model approve').",
    )
    model_gen.add_argument(
        "--candidate-name",
        dest="candidate_name",
        default="candidate_model",
        help="Artifact name to save under models/ (default: candidate_model).",
    )
    model_gen.add_argument("--model", dest="model", default=None, help="Override configured local LLM model name.")
    model_gen.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    model_inspect = model_subparsers.add_parser(
        "inspect",
        formatter_class=_RAW_HELP,
        help="Inspect a persisted candidate model, provenance, and assessments.",
        epilog="Example:\n  featureguard model inspect candidate_model --approval-name approval",
    )
    model_inspect.add_argument(
        "candidate_name",
        nargs="?",
        default="candidate_model",
        help="Candidate artifact name (default: candidate_model).",
    )
    model_inspect.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    model_inspect.add_argument(
        "--spec-name",
        dest="spec_name",
        default="spec",
        help="Specification name to verify approval against (default: spec).",
    )
    model_inspect.add_argument(
        "--approval-name",
        dest="approval_name",
        default=None,
        help="Optional saved approval artifact name to verify against this candidate.",
    )

    model_approve = model_subparsers.add_parser(
        "approve",
        formatter_class=_RAW_HELP,
        help="Export an assessment template or explicitly approve a candidate model.",
        description=(
            "Note: --export-template performs a read-only export initialized to UNRESOLVED and\n"
            "does NOT approve the candidate. To approve, supply --reviewer and review every element."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard model approve candidate_model --export-template assessments.json\n"
            "  featureguard model approve candidate_model --reviewer alice --assessments-file assessments.json"
        ),
    )
    model_approve.add_argument(
        "candidate_name",
        nargs="?",
        default="candidate_model",
        help="Candidate artifact name (default: candidate_model).",
    )
    model_approve.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    model_approve.add_argument(
        "--spec-name",
        dest="spec_name",
        default="spec",
        help="Specification artifact name bound into the approval fingerprint (default: spec).",
    )
    model_approve.add_argument(
        "--approval-name",
        dest="approval_name",
        default="approval",
        help="Artifact name to save under approvals/ (default: approval).",
    )
    model_approve.add_argument(
        "--reviewer",
        default=None,
        help="Human reviewer identifier (required when recording approval; not needed for --export-template).",
    )
    model_approve.add_argument(
        "--assessments-file",
        dest="assessments_file",
        default=None,
        help="Reviewed assessment JSON file (exported via --export-template or '<kind>:<id>' map).",
    )
    model_approve.add_argument(
        "--export-template",
        dest="export_template",
        default=None,
        help="Write a read-only element assessment JSON template initialized to UNRESOLVED (does not approve).",
    )
    model_approve.add_argument("--notes", default="", help="Optional human review notes recorded in the approval.")
    model_approve.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    # featureguard verify
    verify_parser = subparsers.add_parser(
        "verify",
        formatter_class=_RAW_HELP,
        help="Execute end-to-end verification using an approved candidate model.",
        description=(
            "Prerequisites: a validated spec, an approved candidate model, and (unless --no-bindings)\n"
            "approved ActionBindings. Live HTTP verification requires an already-running target app\n"
            "via --target <url>. Use --no-target only to compile and check authority without HTTP calls\n"
            "(--no-target never bypasses URL safety checks for live execution)."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard verify --target http://127.0.0.1:8000 --setup-authorized --explain\n"
            "  featureguard verify --no-target --run-id dry-run-001"
        ),
    )
    verify_parser.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    verify_parser.add_argument("--spec", dest="spec_name", default="spec", help="Specification artifact name (default: spec).")
    verify_parser.add_argument(
        "--candidate",
        dest="candidate_name",
        default="candidate_model",
        help="Approved candidate artifact name (default: candidate_model).",
    )
    verify_parser.add_argument(
        "--candidate-config",
        dest="candidate_config_name",
        default=None,
        help="CandidateConfig profile name providing target URL, policy, spec, and env refs.",
    )
    verify_parser.add_argument(
        "--approval",
        dest="approval_name",
        default="approval",
        help="Approval record artifact name (default: approval).",
    )
    verify_parser.add_argument(
        "--bindings",
        dest="bindings_name",
        default="bindings",
        help="ActionBindings artifact name (default: bindings).",
    )
    verify_parser.add_argument(
        "--no-bindings",
        dest="no_bindings",
        action="store_true",
        help="Run without ActionBindings (scenarios requiring HTTP bindings will remain blocked/unexecuted).",
    )
    verify_parser.add_argument(
        "--target",
        dest="target_url",
        default=None,
        help="Base URL of the already-running target REST application (e.g. http://127.0.0.1:8000).",
    )
    verify_parser.add_argument(
        "--no-target",
        dest="no_target",
        action="store_true",
        help="Compile and check authority/setup without executing live HTTP requests.",
    )
    verify_parser.add_argument(
        "--setup-authorized",
        dest="setup_authorized",
        action="store_true",
        help="Explicitly authorize executing InitialStateSetup HTTP steps against the target.",
    )
    verify_parser.add_argument(
        "--allow-private-network",
        dest="allow_private_network",
        action="store_true",
        help="Permit targeting trusted private/RFC1918 network hosts.",
    )
    verify_parser.add_argument(
        "--explain",
        dest="explain",
        action="store_true",
        help="Generate a non-authoritative AI explanation (M7.5B) via local Ollama.",
    )
    verify_parser.add_argument("--model", dest="model", default=None, help="Override configured local LLM model for --explain.")
    verify_parser.add_argument("--run-id", dest="run_id", default=None, help="Optional artifact name for saving the verification run.")
    verify_parser.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    # featureguard runs {list, show}
    runs_parser = subparsers.add_parser(
        "runs",
        formatter_class=_RAW_HELP,
        help="List and inspect persisted verification runs.",
        epilog=(
            "Examples:\n"
            "  featureguard runs list\n"
            "  featureguard runs show run-001"
        ),
    )
    runs_subparsers = runs_parser.add_subparsers(
        dest="runs_command",
        metavar="SUBCOMMAND",
    )

    runs_list = runs_subparsers.add_parser(
        "list",
        formatter_class=_RAW_HELP,
        help="List persisted verification runs.",
        epilog="Example:\n  featureguard runs list --status completed",
    )
    runs_list.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    runs_list.add_argument("--status", dest="status_filter", default=None, help="Filter runs by workflow status (e.g. completed, blocked).")
    runs_list.add_argument("--spec-id", dest="spec_id", default=None, help="Filter runs by specification ID.")

    runs_show = runs_subparsers.add_parser(
        "show",
        formatter_class=_RAW_HELP,
        help="Show detailed metadata, M4 verdict, diagnostics, explanation, and reports for a run.",
        epilog="Example:\n  featureguard runs show run-001",
    )
    runs_show.add_argument("run_id", help="Run identifier or saved run filename.")
    runs_show.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    runs_diff = runs_subparsers.add_parser(
        "diff",
        formatter_class=_RAW_HELP,
        help="Read-only regression diff between two persisted verification runs (M21).",
        epilog=(
            "Examples:\n"
            "  featureguard runs diff run_01 run_02\n"
            "  featureguard runs diff run_01 run_02 --spec spec --json"
        ),
    )
    runs_diff.add_argument("baseline_run", help="Baseline persisted run name.")
    runs_diff.add_argument("candidate_run", help="Candidate persisted run name.")
    runs_diff.add_argument("--spec", dest="spec_name", default=None, help="Optional saved specification name for M18 coverage comparison.")
    runs_diff.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    # featureguard report export <run_id> --format json|markdown
    report_parser = subparsers.add_parser(
        "report",
        formatter_class=_RAW_HELP,
        help="Export sanitized verification reports.",
        epilog="Example:\n  featureguard report export run-001 --format markdown",
    )
    report_subparsers = report_parser.add_subparsers(
        dest="report_command",
        metavar="SUBCOMMAND",
    )

    report_export = report_subparsers.add_parser(
        "export",
        formatter_class=_RAW_HELP,
        help="Export a verification run report in JSON or Markdown format.",
        epilog=(
            "Examples:\n"
            "  featureguard report export run-001 --format json\n"
            "  featureguard report export run-001 --format markdown --out reports\\summary.md --overwrite"
        ),
    )
    report_export.add_argument("run_id", help="Run identifier to export.")
    report_export.add_argument(
        "--format",
        dest="report_format",
        required=True,
        choices=["json", "markdown", "md"],
        help="Export format ('json' or 'markdown').",
    )
    report_export.add_argument(
        "--out",
        dest="output_path",
        default=None,
        help="Output path inside the project workspace (defaults to reports/<run_id>_report.<ext>).",
    )
    report_export.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    report_export.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    # featureguard bindings {init, import, show}
    bindings_parser = subparsers.add_parser(
        "bindings",
        formatter_class=_RAW_HELP,
        help="Initialize, import, and inspect user-authored ActionBindings and InitialStateSetup.",
        description=(
            "Manage HTTP ActionBindings mapping StateModel transitions to target endpoints.\n"
            "Important: 'bindings init' generates '/TODO/<transition_id>' placeholders with\n"
            "'pending_approval' status. Unapproved bindings block 'featureguard verify'."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard bindings init --candidate candidate_model --out bindings.json\n"
            "  featureguard bindings import --file bindings.json --name bindings --overwrite\n"
            "  featureguard bindings show bindings"
        ),
    )
    bindings_subparsers = bindings_parser.add_subparsers(
        dest="bindings_command",
        metavar="SUBCOMMAND",
    )

    bindings_init = bindings_subparsers.add_parser(
        "init",
        formatter_class=_RAW_HELP,
        help="Generate an unapproved ActionBinding JSON template from a candidate model.",
        description=(
            "Prerequisite: a saved candidate model with transitions.\n"
            "The output contains '/TODO/<transition_id>' placeholders and 'pending_approval'\n"
            "status and is NOT immediately executable by 'featureguard verify'."
        ),
        epilog="Example:\n  featureguard bindings init --candidate candidate_model --out bindings.json",
    )
    bindings_init.add_argument("--candidate", dest="candidate_name", required=True, help="Candidate model artifact name.")
    bindings_init.add_argument("--out", dest="output_path", required=True, help="Output JSON file path for the starter template.")
    bindings_init.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    bindings_init.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    bindings_import = bindings_subparsers.add_parser(
        "import",
        formatter_class=_RAW_HELP,
        help="Validate and store user-authored ActionBindings from a JSON file.",
        description=(
            "Validates schema and rejects plaintext credentials in headers.\n"
            "Imported bindings retain their 'approval_status' ('approved' required for 'verify')."
        ),
        epilog="Example:\n  featureguard bindings import --file bindings.json --name bindings --overwrite",
    )
    bindings_import.add_argument("--file", dest="file_path", required=True, help="Path to the ActionBindings JSON file.")
    bindings_import.add_argument("--name", dest="bindings_name", default="bindings", help="Artifact name under bindings/ (default: bindings).")
    bindings_import.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    bindings_import.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    bindings_show = bindings_subparsers.add_parser(
        "show",
        formatter_class=_RAW_HELP,
        help="Display persisted ActionBindings and InitialStateSetup metadata.",
        epilog="Example:\n  featureguard bindings show bindings",
    )
    bindings_show.add_argument("bindings_name", nargs="?", default="bindings", help="Bindings artifact name (default: bindings).")
    bindings_show.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    # featureguard config {show, init, validate}
    config_parser = subparsers.add_parser(
        "config",
        formatter_class=_RAW_HELP,
        help="Inspect, initialize, and validate FeatureGuard configuration.",
        description="Inspect configuration precedence (CLI > project > env > global > defaults) without exposing secrets.",
        epilog=(
            "Examples:\n"
            "  featureguard config init\n"
            "  featureguard config show\n"
            "  featureguard config validate"
        ),
    )
    config_subparsers = config_parser.add_subparsers(
        dest="config_command",
        metavar="SUBCOMMAND",
    )

    config_show = config_subparsers.add_parser(
        "show",
        formatter_class=_RAW_HELP,
        help="Display configuration locations, precedence, and secret-safe effective values.",
        epilog="Example:\n  featureguard config show --json",
    )
    config_show.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    config_init = config_subparsers.add_parser(
        "init",
        formatter_class=_RAW_HELP,
        help="Create a default global configuration file.",
        epilog="Example:\n  featureguard config init --overwrite",
    )
    config_init.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    config_validate = config_subparsers.add_parser(
        "validate",
        formatter_class=_RAW_HELP,
        help="Validate global and optional project configuration.",
        epilog="Example:\n  featureguard --project-path .\\OrdersDemo config validate",
    )
    config_validate.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    # featureguard code {inspect, trace, evidence, export}
    code_parser = subparsers.add_parser(
        "code",
        formatter_class=_RAW_HELP,
        help="Run strictly advisory static Code Intelligence (M5) against Python source code.",
        description=(
            "Statically inspect Python source code (AST, FastAPI/Flask routes, Pydantic schemas,\n"
            "imports) and requirement traceability without importing or executing candidate code.\n"
            "ADVISORY ONLY: Static evidence never produces M4 verdicts or approves models/bindings."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard code inspect --source .\\candidate_app --spec spec --save-as scan_01\n"
            "  featureguard code trace --analysis scan_01\n"
            "  featureguard code evidence ROUTE-001 --analysis scan_01\n"
            "  featureguard code export --format markdown --analysis scan_01 --out code_report.md"
        ),
    )
    code_subparsers = code_parser.add_subparsers(
        dest="code_command",
        metavar="SUBCOMMAND",
    )

    code_inspect = code_subparsers.add_parser(
        "inspect",
        formatter_class=_RAW_HELP,
        help="Statically inspect a candidate Python source directory (routes, symbols, schemas, imports).",
        epilog="Example:\n  featureguard code inspect --source .\\candidate_app --spec spec --save-as scan_01",
    )
    code_inspect.add_argument("--source", dest="source_dir", required=True, help="Path to the candidate Python source directory.")
    code_inspect.add_argument("--spec", dest="spec_name", default=None, help="Optional requirement spec name for advisory traceability.")
    code_inspect.add_argument(
        "--framework",
        dest="framework",
        default=None,
        choices=["fastapi", "flask", "unknown"],
        help="Filter displayed routes by detected framework ('fastapi', 'flask', or 'unknown').",
    )
    code_inspect.add_argument(
        "--limit",
        dest="limit",
        type=int,
        default=None,
        help="Override max scanned files limit (positive integer).",
    )
    code_inspect.add_argument("--save-as", dest="save_as", default=None, help="Save advisory analysis under artifacts/ for trace/evidence/export.")
    code_inspect.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    code_inspect.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    code_trace = code_subparsers.add_parser(
        "trace",
        formatter_class=_RAW_HELP,
        help="View advisory requirement-to-code traceability and unmapped requirements.",
        epilog="Example:\n  featureguard code trace --analysis scan_01 --unmapped-only",
    )
    code_trace.add_argument("--analysis", dest="analysis_name", default=None, help="Saved code analysis artifact name.")
    code_trace.add_argument("--source", dest="source_dir", default=None, help="Candidate source directory for a fresh scan (if --analysis omitted).")
    code_trace.add_argument("--spec", dest="spec_name", default=None, help="Specification name when scanning --source directly (default: spec).")
    code_trace.add_argument("--unmapped-only", dest="unmapped_only", action="store_true", help="Show only requirements without static code matches.")
    code_trace.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    code_evidence = code_subparsers.add_parser(
        "evidence",
        formatter_class=_RAW_HELP,
        help="Inspect bounded static evidence and location for a route, symbol, or schema ID.",
        epilog="Example:\n  featureguard code evidence ROUTE-001 --analysis scan_01",
    )
    code_evidence.add_argument("target_id", help="Route, symbol, or schema identifier from 'code inspect' or 'code trace'.")
    code_evidence.add_argument("--analysis", dest="analysis_name", default=None, help="Saved code analysis artifact name.")
    code_evidence.add_argument("--source", dest="source_dir", default=None, help="Candidate source directory for a fresh scan (if --analysis omitted).")
    code_evidence.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    code_export = code_subparsers.add_parser(
        "export",
        formatter_class=_RAW_HELP,
        help="Export a previously saved advisory Code Intelligence analysis to JSON or Markdown.",
        epilog="Example:\n  featureguard code export --format markdown --analysis scan_01 --out code_report.md",
    )
    code_export.add_argument(
        "--format",
        dest="report_format",
        required=True,
        choices=["json", "markdown", "md"],
        help="Export format ('json' or 'markdown').",
    )
    code_export.add_argument("--analysis", dest="analysis_name", required=True, help="Saved code analysis artifact name.")
    code_export.add_argument("--out", dest="output_path", required=True, help="Destination file path for the exported report.")
    code_export.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    code_export.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    code_analyze = code_subparsers.add_parser(
        "analyze",
        formatter_class=_RAW_HELP,
        help="Run shallow or opt-in --deep advisory code analysis (M10.2-M10.6).",
        epilog="Example:\n  featureguard code analyze --source ./app --deep --format markdown --out report.md",
    )
    code_analyze.add_argument("--source", dest="source_dir", required=True, help="Candidate source directory to analyze.")
    code_analyze.add_argument("--deep", action="store_true", help="Enable M10.2-M10.6 deep structural analysis.")
    code_analyze.add_argument("--spec", dest="spec_name", default=None, help="Optional saved specification name for evidence mapping.")
    code_analyze.add_argument("--save-as", dest="save_as", default=None, help="Optional artifact name to persist analysis in project workspace.")
    code_analyze.add_argument("--format", dest="report_format", default=None, choices=["json", "markdown", "md"], help="Export format when --out is given.")
    code_analyze.add_argument("--out", dest="output_path", default=None, help="Optional output path for JSON or Markdown report.")
    code_analyze.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    code_analyze.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    # featureguard candidate
    cand_parser = subparsers.add_parser(
        "candidate",
        formatter_class=_RAW_HELP,
        help="Manage secret-free candidate configuration profiles.",
        description=(
            "Create, inspect, validate, export, and import CandidateConfig profiles\n"
            "(stored in candidates/<name>.json without plaintext credentials)."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard candidate create app_a --target http://127.0.0.1:8001 --env tok=env:APP_A_TOKEN\n"
            "  featureguard candidate validate app_a --check-env"
        ),
    )
    cand_sub = cand_parser.add_subparsers(dest="candidate_command", metavar="CANDIDATE_COMMAND")

    cand_create = cand_sub.add_parser("create", help="Create a new candidate configuration.")
    cand_create.add_argument("name", help="Candidate configuration name.")
    cand_create.add_argument("--spec", dest="spec_name", default=None, help="Linked specification name.")
    cand_create.add_argument("--target", dest="target_url", default=None, help="Target base URL.")
    cand_create.add_argument("--description", dest="description", default="", help="Candidate description.")
    cand_create.add_argument(
        "--allow-loopback",
        dest="allow_loopback",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Allow loopback target URLs (default: true).",
    )
    cand_create.add_argument(
        "--allow-private-network",
        dest="allow_private_network",
        action="store_true",
        help="Allow private/RFC1918 target hosts.",
    )
    cand_create.add_argument(
        "--env",
        dest="env_items",
        action="append",
        default=[],
        help="Environment reference mapping KEY=env:VAR_NAME (repeatable).",
    )
    cand_create.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    cand_create.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    cand_list = cand_sub.add_parser("list", help="List candidate configurations.")
    cand_list.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    cand_show = cand_sub.add_parser("show", help="Show a candidate configuration.")
    cand_show.add_argument("name", help="Candidate configuration name.")
    cand_show.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    cand_set_env = cand_sub.add_parser("set-env", help="Set an environment reference on a candidate.")
    cand_set_env.add_argument("name", help="Candidate configuration name.")
    cand_set_env.add_argument("--env", dest="env_assignment", required=True, help="KEY=env:VAR_NAME.")
    cand_set_env.add_argument("--non-secret", dest="non_secret", action="store_true", help="Mark as non-secret.")
    cand_set_env.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    cand_unset_env = cand_sub.add_parser("unset-env", help="Remove an environment reference from a candidate.")
    cand_unset_env.add_argument("name", help="Candidate configuration name.")
    cand_unset_env.add_argument("--key", dest="key", required=True, help="Logical placeholder key to remove.")
    cand_unset_env.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    cand_link = cand_sub.add_parser("link-spec", help="Link a specification to a candidate.")
    cand_link.add_argument("name", help="Candidate configuration name.")
    cand_link.add_argument("--spec", dest="spec_name", required=True, help="Specification artifact name.")
    cand_link.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    cand_validate = cand_sub.add_parser("validate", help="Validate candidate configuration.")
    cand_validate.add_argument("name", help="Candidate configuration name.")
    cand_validate.add_argument("--check-env", dest="check_env", action="store_true", help="Check declared env vars.")
    cand_validate.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    cand_export = cand_sub.add_parser("export", help="Export candidate configuration JSON.")
    cand_export.add_argument("name", help="Candidate configuration name.")
    cand_export.add_argument("--out", dest="output_path", required=True, help="Destination file path.")
    cand_export.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    cand_export.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    cand_import = cand_sub.add_parser("import", help="Import candidate configuration JSON.")
    cand_import.add_argument("--file", dest="file_path", required=True, help="Source candidate JSON file.")
    cand_import.add_argument("--name", dest="name", default=None, help="Optional override candidate name.")
    cand_import.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    cand_import.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    # featureguard diagnose
    diag_parser = subparsers.add_parser(
        "diagnose",
        formatter_class=_RAW_HELP,
        help="Capture, localize, generate workflows, prepare reproductions, and compare failures (M11).",
        description=(
            "Advisory failure diagnostics built on authoritative M4 verification runs\n"
            "and M10 deep code intelligence. Never overrides M4 verdicts or edits source."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard diagnose capture run_01\n"
            "  featureguard diagnose localize <failure-case-id> --source ./app --spec spec\n"
            "  featureguard diagnose workflow <failure-case-id> --source ./app --spec spec --out workflow.md\n"
            "  featureguard diagnose compare <failure-case-id> run_01 run_02"
        ),
    )
    diag_sub = diag_parser.add_subparsers(dest="diagnose_command", metavar="<subcommand>")

    d_cap = diag_sub.add_parser("capture", help="Capture a secret-safe FailureCase from a saved run.")
    d_cap.add_argument("run_name", help="Saved verification run name.")
    d_cap.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    d_cap.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    d_list = diag_sub.add_parser("list", help="List persisted FailureCase IDs.")
    d_list.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    d_show = diag_sub.add_parser("show", help="Show a persisted FailureCase.")
    d_show.add_argument("failure_case_id", help="Persisted FailureCase ID.")
    d_show.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    d_loc = diag_sub.add_parser("localize", help="Generate a deterministic fault-localization report.")
    d_loc.add_argument("failure_case_id", help="Persisted FailureCase ID.")
    d_loc.add_argument("--source", dest="source_dir", default=None, help="Optional candidate source directory.")
    d_loc.add_argument("--spec", dest="spec_name", default=None, help="Optional saved specification name.")
    d_loc.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    d_loc.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    d_wf = diag_sub.add_parser("workflow", help="Generate an ordered investigation workflow.")
    d_wf.add_argument("failure_case_id", help="Persisted FailureCase ID.")
    d_wf.add_argument("--source", dest="source_dir", default=None, help="Optional candidate source directory.")
    d_wf.add_argument("--spec", dest="spec_name", default=None, help="Optional saved specification name.")
    d_wf.add_argument("--format", dest="report_format", default="markdown", choices=["json", "markdown", "md"], help="Export format when --out is given.")
    d_wf.add_argument("--out", dest="output_path", default=None, help="Optional output file path.")
    d_wf.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    d_wf.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)
    d_wf.add_argument(
        "--use-memory",
        dest="use_memory",
        action="store_true",
        help="Include optional M16 historical knowledge hints (strictly advisory; never evidence).",
    )

    d_prep = diag_sub.add_parser("prepare-reproduction", help="Prepare a fingerprinted reproduction request (no execution).")
    d_prep.add_argument("failure_case_id", help="Persisted FailureCase ID.")
    d_prep.add_argument("--target-url", dest="target_url", required=True, help="Target base URL.")
    d_prep.add_argument("--methods", dest="methods", default="GET", help="Comma-separated HTTP methods (default: GET).")
    d_prep.add_argument("--candidate", dest="candidate_name", default=None, help="Optional CandidateConfig name.")
    d_prep.add_argument("--spec", dest="spec_name", default=None, help="Optional saved specification name.")
    d_prep.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    d_cmp = diag_sub.add_parser("compare", help="Compare original and reproduced M4 verification runs.")
    d_cmp.add_argument("failure_case_id", help="Persisted FailureCase ID.")
    d_cmp.add_argument("original_run_name", help="Original saved run name.")
    d_cmp.add_argument("new_run_name", help="New saved run name.")
    d_cmp.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)
    d_cmp.add_argument("--overwrite", action="store_true", help=_OVERWRITE_HELP)

    # featureguard knowledge {list, search, show, candidates, promote, history, revoke, deprecate}
    know_parser = subparsers.add_parser(
        "knowledge",
        formatter_class=_RAW_HELP,
        help="Inspect, search, promote, and manage advisory knowledge (M16).",
        description=(
            "Advisory Experience & Knowledge Engine commands.\n"
            "Retrieved knowledge is NEVER current project evidence and never alters M4 verdicts."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard knowledge list --scope project\n"
            "  featureguard knowledge search \"DELETE\" --scope both --framework fastapi\n"
            "  featureguard knowledge candidates\n"
            "  featureguard knowledge promote <id> --sha256 <hash> --approved-by alice --reason \"Reusable\" --confirm"
        ),
    )
    know_sub = know_parser.add_subparsers(dest="knowledge_command", metavar="<subcommand>")

    k_list = know_sub.add_parser("list", help="List project-local or shared knowledge items.")
    k_list.add_argument("--scope", default="project", choices=["project", "shared"], help="Knowledge scope.")
    k_list.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    k_search = know_sub.add_parser("search", help="Deterministically search advisory knowledge.")
    k_search.add_argument("query_text", nargs="?", default="", help="Optional keyword/phrase query.")
    k_search.add_argument("--scope", default="both", choices=["project", "shared", "both"], help="Search scope.")
    k_search.add_argument("--framework", default=None, help="Comma-separated framework filter tags.")
    k_search.add_argument("--category", default=None, help="Optional KnowledgeCategory filter.")
    k_search.add_argument("--min-confidence", dest="min_confidence", default=None, choices=["low", "medium", "high"], help="Minimum confidence filter.")
    k_search.add_argument("--limit", type=int, default=None, help="Maximum results per scope.")
    k_search.add_argument("--include-related", dest="include_related", action="store_true", help="Include lightweight related IDs.")
    k_search.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    k_show = know_sub.add_parser("show", help="Show a single knowledge item and provenance.")
    k_show.add_argument("knowledge_id", help="Knowledge item ID.")
    k_show.add_argument("--scope", default="project", choices=["project", "shared"], help="Knowledge scope.")
    k_show.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    k_cand = know_sub.add_parser("candidates", help="List project-local items eligible for promotion.")
    k_cand.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    k_prom = know_sub.add_parser("promote", help="Promote an approved, sanitized local item to shared storage.")
    k_prom.add_argument("knowledge_id", help="Project-local knowledge item ID.")
    k_prom.add_argument("--sha256", dest="content_sha256", required=True, help="Exact content_sha256 being approved.")
    k_prom.add_argument("--approved-by", dest="approved_by", required=True, help="Reviewer identifier.")
    k_prom.add_argument("--reason", required=True, help="Reason for shared promotion.")
    k_prom.add_argument("--confirm", action="store_true", help="Explicit confirmation required.")
    k_prom.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    k_hist = know_sub.add_parser("history", help="Show append-only revision history.")
    k_hist.add_argument("knowledge_id", help="Knowledge item ID.")
    k_hist.add_argument("--scope", default="project", choices=["project", "shared"], help="Knowledge scope.")
    k_hist.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    for cmd_name, cmd_help in (("revoke", "Reversibly revoke a knowledge item."), ("deprecate", "Reversibly deprecate a knowledge item.")):
        k_lc = know_sub.add_parser(cmd_name, help=cmd_help)
        k_lc.add_argument("knowledge_id", help="Knowledge item ID.")
        k_lc.add_argument("--scope", default="project", choices=["project", "shared"], help="Knowledge scope.")
        k_lc.add_argument("--actor", required=True, help="Actor identifier.")
        k_lc.add_argument("--reason", required=True, help="Reason for lifecycle change.")
        k_lc.add_argument("--confirm", action="store_true", help="Explicit confirmation required.")
        k_lc.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    k_val = know_sub.add_parser("validate", help="Inspect and manage M17 validation overlays.")
    kv_sub = k_val.add_subparsers(dest="validate_command", metavar="<validate-subcommand>")

    for vcmd, vhelp in (
        ("show", "Show persisted validation assessment."),
        ("observations", "List recorded validation observations."),
        ("contradictions", "Detect and list contradiction records."),
        ("history", "Show append-only validation review history."),
    ):
        vp = kv_sub.add_parser(vcmd, help=vhelp)
        vp.add_argument("knowledge_id", help="Knowledge item ID.")
        vp.add_argument("--scope", default="project", choices=["project", "shared"], help="Knowledge scope.")
        vp.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    kv_assess = kv_sub.add_parser("assess", help="Compute and save a deterministic confidence assessment from persisted evidence.")
    kv_assess.add_argument("knowledge_id", help="Knowledge item ID.")
    kv_assess.add_argument("--scope", default="project", choices=["project", "shared"], help="Knowledge scope.")
    kv_assess.add_argument("--stale", dest="is_stale", action="store_true")
    kv_assess.add_argument("--incompatible", dest="is_incompatible", action="store_true")
    kv_assess.add_argument("--revalidation-suggested", dest="revalidation_suggested", action="store_true")
    kv_assess.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    for vcmd, vhelp in (
        ("resolve", "Resolve a contradiction record."),
        ("reopen", "Reopen a previously resolved contradiction record."),
    ):
        vp = kv_sub.add_parser(vcmd, help=vhelp)
        vp.add_argument("contradiction_id", help="Contradiction record ID.")
        vp.add_argument("--knowledge-id", dest="knowledge_id", required=True, help="Knowledge item ID.")
        vp.add_argument("--scope", default="project", choices=["project", "shared"], help="Knowledge scope.")
        vp.add_argument("--reviewer", required=True, help="Reviewer identifier (audit metadata).")
        vp.add_argument("--reason", required=True, help="Resolution/reopen reason.")
        vp.add_argument("--confirm", action="store_true", help="Explicit confirmation required.")
        vp.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    kv_fresh = kv_sub.add_parser("freshness", help="Evaluate freshness and applicability (read-only).")
    kv_fresh.add_argument("knowledge_id", help="Knowledge item ID.")
    kv_fresh.add_argument("--scope", default="project", choices=["project", "shared"], help="Knowledge scope.")
    kv_fresh.add_argument("--framework", default=None)
    kv_fresh.add_argument("--framework-version", dest="framework_version", default=None)
    kv_fresh.add_argument("--python-minor", dest="python_minor", default=None)
    kv_fresh.add_argument("--api-tag", dest="api_tag", default=None)
    kv_fresh.add_argument("--config-tags", dest="config_tags", default=None)
    kv_fresh.add_argument("--superseded-by", dest="superseded_by", default=None)
    kv_fresh.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    kv_rev = kv_sub.add_parser("review", help="Record an explicit human validation review decision.")
    kv_rev.add_argument("knowledge_id", help="Knowledge item ID.")
    kv_rev.add_argument(
        "--action",
        required=True,
        choices=[
            "validate",
            "reject",
            "resolve_contradiction",
            "confirm_contradiction",
            "mark_context_dependent",
            "mark_stale",
            "request_revalidation",
            "restore",
        ],
    )
    kv_rev.add_argument("--scope", default="project", choices=["project", "shared"], help="Knowledge scope.")
    kv_rev.add_argument("--reviewer", required=True, help="Reviewer identifier (audit metadata).")
    kv_rev.add_argument("--reason", required=True, help="Review rationale.")
    kv_rev.add_argument("--sha256", dest="content_sha256", default=None, help="Optional expected content_sha256.")
    kv_rev.add_argument("--confirm", action="store_true", help="Explicit confirmation required.")
    kv_rev.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    # featureguard coverage {analyze}
    cov_parser = subparsers.add_parser(
        "coverage",
        formatter_class=_RAW_HELP,
        help="Analyze M18 verification coverage, assertion strength, and evidence sufficiency (advisory).",
        epilog=(
            "Examples:\n"
            "  featureguard coverage analyze --spec spec --run run_01\n"
            "  featureguard coverage analyze --spec spec --run run_01 --source ./app --use-memory --json"
        ),
    )
    cov_sub = cov_parser.add_subparsers(dest="coverage_command", metavar="SUBCOMMAND")
    cov_an = cov_sub.add_parser(
        "analyze",
        formatter_class=_RAW_HELP,
        help="Compute a read-only requirement-to-evidence coverage matrix for a spec and run.",
        epilog=(
            "Examples:\n"
            "  featureguard coverage analyze --spec spec --run run_01\n"
            "  featureguard coverage analyze --spec spec --run run_01 --source ./app --plan --use-memory"
        ),
    )
    cov_an.add_argument("--spec", required=True, help="Saved requirement specification artifact name.")
    cov_an.add_argument("--run", required=True, help="Saved verification run artifact name.")
    cov_an.add_argument("--source", default=None, help="Optional candidate source directory for static-only path comparison.")
    cov_an.add_argument("--plan", dest="include_plan", action="store_true", help="Include deterministic scenario planning summary.")
    cov_an.add_argument("--use-memory", dest="use_memory", action="store_true", help="Include advisory M16/M17 historical knowledge hints (hypothesis only).")
    cov_an.add_argument("--framework", default=None, help="Comma-separated framework tags for advisory knowledge lookup.")
    cov_an.add_argument("--max-gaps", dest="max_gaps", type=int, default=None, help="Optional maximum number of coverage gaps returned.")
    cov_an.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    # featureguard dashboard
    dash_parser = subparsers.add_parser(
        "dashboard",
        formatter_class=_RAW_HELP,
        help="Launch the local loopback-only SpecTrace web dashboard (ESC-1.3).",
        epilog=(
            "Examples:\n"
            "  featureguard dashboard\n"
            "  featureguard dashboard --port 8766\n"
            "  featureguard dashboard --project-path .\\MyProject --source-root complete=.\\examples\\student_management\\complete\\app"
        ),
    )
    dash_parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Local loopback port to bind (default: 8765; binds exclusively to 127.0.0.1).",
    )
    dash_parser.add_argument(
        "--source-root",
        dest="source_roots",
        action="append",
        default=None,
        metavar="ID=PATH",
        help="Register a safe source directory for M5/M10 Code Intelligence (repeatable).",
    )
    dash_parser.add_argument(
        "--project-path",
        dest="sub_project_path",
        default=None,
        help=_PROJECT_PATH_HELP,
    )

    # featureguard desktop
    desk_parser = subparsers.add_parser(
        "desktop",
        formatter_class=_RAW_HELP,
        help="Open the local loopback-only SpecTrace dashboard in a desktop window.",
        epilog=(
            "Requires the optional 'desktop' dependency (pywebview).\n"
            "Install with: pip install \".[desktop]\"\n\n"
            "Examples:\n"
            "  featureguard desktop\n"
            "  featureguard desktop --project-path .\\MyProject"
        ),
    )
    desk_parser.add_argument(
        "--project-path",
        dest="sub_project_path",
        default=None,
        help=_PROJECT_PATH_HELP,
    )

    # featureguard contract {inspect,list,show,drafts,export-bindings}
    ct_parser = subparsers.add_parser(
        "contract",
        formatter_class=_RAW_HELP,
        help="Inspect OpenAPI 3.x contracts, generate drafts, and record human reviews (M20).",
        epilog=(
            "Examples:\n"
            "  featureguard contract inspect --file .\\openapi.json --save-as api_v1\n"
            "  featureguard contract drafts generate api_v1 --save-as api_drafts\n"
            "  featureguard contract drafts review api_drafts --export-template review.json"
        ),
    )
    ct_sub = ct_parser.add_subparsers(dest="contract_command", metavar="SUBCOMMAND")

    ct_insp = ct_sub.add_parser("inspect", help="Parse and normalize a local OpenAPI 3.0/3.1 file offline.")
    ct_insp.add_argument("--file", dest="file_path", required=True, help="Path to local OpenAPI JSON/YAML file.")
    ct_insp.add_argument("--format", dest="fmt", choices=["json", "yaml"], default=None, help="Optional input format hint.")
    ct_insp.add_argument("--save-as", dest="save_as", default=None, help="Persist normalized contract into artifacts/.")
    ct_insp.add_argument("--overwrite", action="store_true", help="Overwrite existing artifact.")
    ct_insp.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    ct_list = ct_sub.add_parser("list", help="List persisted contract artifacts in the workspace.")
    ct_list.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    ct_show = ct_sub.add_parser("show", help="Show a persisted normalized OpenAPI contract.")
    ct_show.add_argument("contract_name", help="Saved contract artifact name.")
    ct_show.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    ct_drafts = ct_sub.add_parser("drafts", help="Generate, inspect, and review advisory contract drafts.")
    ct_dsub = ct_drafts.add_subparsers(dest="contract_drafts_command", metavar="DRAFTS_CMD")

    ct_dgen = ct_dsub.add_parser("generate", help="Generate pending_approval drafts from a persisted contract.")
    ct_dgen.add_argument("contract_name", help="Saved contract artifact name.")
    ct_dgen.add_argument("--save-as", dest="save_as", default=None, help="Draft set artifact name.")
    ct_dgen.add_argument("--max-drafts-per-op", dest="max_drafts_per_op", type=int, default=None, help="Per-operation draft cap.")
    ct_dgen.add_argument("--max-total", dest="max_total", type=int, default=None, help="Total draft cap.")
    ct_dgen.add_argument("--overwrite", action="store_true", help="Overwrite existing draft set.")
    ct_dgen.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    ct_dshow = ct_dsub.add_parser("show", help="Inspect a persisted contract draft set.")
    ct_dshow.add_argument("draft_set_name", help="Saved draft set artifact name.")
    ct_dshow.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    ct_drev = ct_dsub.add_parser("review", help="Export an unresolved review template or record human decisions.")
    ct_drev.add_argument("draft_set_name", help="Saved draft set artifact name.")
    ct_drev.add_argument("--export-template", dest="export_template", default=None, help="Write unresolved template JSON.")
    ct_drev.add_argument("--reviewer", default=None, help="Reviewer attribution identifier (not cryptographic auth).")
    ct_drev.add_argument("--decisions-file", dest="decisions_file", default=None, help="JSON file with explicit decisions.")
    ct_drev.add_argument("--contract", dest="contract_name", default=None, help="Persisted contract artifact name.")
    ct_drev.add_argument("--save-as", dest="save_as", default=None, help="Review record artifact name.")
    ct_drev.add_argument("--confirm", action="store_true", help="Explicitly confirm recording human review.")
    ct_drev.add_argument("--overwrite", action="store_true", help="Overwrite existing output/review.")
    ct_drev.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    ct_exp = ct_sub.add_parser("export-bindings", help="Export only explicitly approved drafts from a matching review.")
    ct_exp.add_argument("draft_set_name", help="Saved draft set artifact name.")
    ct_exp.add_argument("--review", dest="review_name", required=True, help="Saved review record name.")
    ct_exp.add_argument("--contract", dest="contract_name", default=None, help="Persisted contract artifact name.")
    ct_exp.add_argument("--out", dest="out_path", required=True, help="Output JSON file path.")
    ct_exp.add_argument("--overwrite", action="store_true", help="Overwrite existing output file.")
    ct_exp.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    ct_imp = ct_sub.add_parser(
        "import-approved",
        help="Import explicitly approved drafts into a standalone non-executable bundle in artifacts/.",
    )
    ct_imp.add_argument("draft_set_name", help="Saved draft set artifact name.")
    ct_imp.add_argument("--review", dest="review_name", required=True, help="Saved review record name.")
    ct_imp.add_argument("--reviewer", required=True, help="Importer/reviewer attribution identifier.")
    ct_imp.add_argument("--contract", dest="contract_name", default=None, help="Persisted contract artifact name.")
    ct_imp.add_argument("--save-as", dest="save_as", default=None, help="Import bundle artifact name.")
    ct_imp.add_argument("--confirm", action="store_true", help="Explicitly confirm importing approved drafts.")
    ct_imp.add_argument("--overwrite", action="store_true", help="Overwrite existing import bundle artifact.")
    ct_imp.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    ct_imports = ct_sub.add_parser("imports", help="Inspect persisted approved contract import bundles.")
    ct_isub = ct_imports.add_subparsers(dest="contract_imports_command", metavar="IMPORTS_CMD")

    ct_icheck = ct_isub.add_parser(
        "check",
        help="Read-only SHA-256 staleness check of an import bundle against its persisted contract.",
    )
    ct_icheck.add_argument("import_name", help="Saved import bundle artifact name.")
    ct_icheck.add_argument("--contract", dest="contract_name", default=None, help="Explicit contract artifact name.")
    ct_icheck.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    # featureguard mapping {template,record,show,export-drafts}
    mp_parser = subparsers.add_parser(
        "mapping",
        formatter_class=_RAW_HELP,
        help="Bridge approved OpenAPI import bundles to pending_approval ActionBinding drafts (M22).",
        description=(
            "Explicit human-gated M20 -> M6 binding mapping workflow.\n"
            "Important: exported ActionBinding drafts are always 'pending_approval' and\n"
            "require 'featureguard bindings import --file <path>' plus explicit human approval."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard mapping template --candidate cand --import imp --contract api --out tmpl.json\n"
            "  featureguard mapping record --candidate cand --import imp --contract api --file filled.json --reviewer alice --name map_v1 --confirm\n"
            "  featureguard mapping show map_v1\n"
            "  featureguard mapping export-drafts --mapping map_v1 --candidate cand --contract api --out drafts.json"
        ),
    )
    mp_sub = mp_parser.add_subparsers(dest="mapping_command", metavar="SUBCOMMAND")

    mp_tmpl = mp_sub.add_parser(
        "template",
        formatter_class=_RAW_HELP,
        help="Export a verified, unresolved mapping template JSON.",
        epilog="Example:\n  featureguard mapping template --candidate cand --import imp --contract api --out tmpl.json",
    )
    mp_tmpl.add_argument("--candidate", dest="candidate_name", required=True, help="Saved candidate model artifact name.")
    mp_tmpl.add_argument("--import", dest="import_name", required=True, help="Saved approved import bundle name.")
    mp_tmpl.add_argument("--contract", dest="contract_name", required=True, help="Saved contract artifact name.")
    mp_tmpl.add_argument("--out", dest="out_path", required=True, help="Output JSON file path (must not exist).")
    mp_tmpl.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    mp_rec = mp_sub.add_parser(
        "record",
        formatter_class=_RAW_HELP,
        help="Validate and persist a human-reviewed BindingMappingRecord in approvals/.",
        epilog="Example:\n  featureguard mapping record --candidate cand --import imp --contract api --file filled.json --reviewer alice --name map_v1 --confirm",
    )
    mp_rec.add_argument("--candidate", dest="candidate_name", required=True, help="Saved candidate model artifact name.")
    mp_rec.add_argument("--import", dest="import_name", required=True, help="Saved approved import bundle name.")
    mp_rec.add_argument("--contract", dest="contract_name", required=True, help="Saved contract artifact name.")
    mp_rec.add_argument("--file", dest="file_path", required=True, help="Filled mapping template JSON file path.")
    mp_rec.add_argument("--reviewer", required=True, help="Reviewer attribution identifier.")
    mp_rec.add_argument("--name", dest="record_name", required=True, help="Mapping record artifact name.")
    mp_rec.add_argument("--confirm", action="store_true", help="Explicit confirmation required to record mapping.")
    mp_rec.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    mp_show = mp_sub.add_parser(
        "show",
        formatter_class=_RAW_HELP,
        help="Show a persisted BindingMappingRecord from approvals/.",
        epilog="Example:\n  featureguard mapping show map_v1",
    )
    mp_show.add_argument("record_name", help="Saved binding mapping record name.")
    mp_show.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    mp_exp = mp_sub.add_parser(
        "export-drafts",
        formatter_class=_RAW_HELP,
        help="Export pending_approval ActionBinding drafts (requires 'bindings import' and human approval).",
        epilog="Example:\n  featureguard mapping export-drafts --mapping map_v1 --candidate cand --contract api --out drafts.json",
    )
    mp_exp.add_argument("--mapping", dest="mapping_name", required=True, help="Saved binding mapping record name.")
    mp_exp.add_argument("--candidate", dest="candidate_name", required=True, help="Saved candidate model artifact name.")
    mp_exp.add_argument("--contract", dest="contract_name", required=True, help="Saved contract artifact name.")
    mp_exp.add_argument("--out", dest="out_path", required=True, help="Output JSON file path (must not exist).")
    mp_exp.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    # featureguard checks {template,build}
    ck_parser = subparsers.add_parser(
        "checks",
        formatter_class=_RAW_HELP,
        help="Human-filled form for stateless HTTP request checks (no LLM calls).",
        description=(
            "Export and build stateless HTTP checks from an existing specification.\n"
            "Never calls an LLM, never approves candidates or bindings, and never overwrites files."
        ),
        epilog=(
            "Examples:\n"
            "  featureguard checks template spec --out checks.json\n"
            "  featureguard checks build --spec spec --file checks.json --reviewer alice --confirm "
            "--candidate-name checks_cand --bindings-name checks_bind --bindings-out bindings.json"
        ),
    )
    ck_sub = ck_parser.add_subparsers(dest="checks_command", metavar="SUBCOMMAND")

    ck_tpl = ck_sub.add_parser(
        "template",
        formatter_class=_RAW_HELP,
        help="Export a deterministic, human-fillable stateless checks template JSON.",
        epilog="Example:\n  featureguard checks template spec --out checks.json",
    )
    ck_tpl.add_argument("spec_name", help="Saved specification artifact name.")
    ck_tpl.add_argument("--out", dest="out_path", required=True, help="Output JSON file path (must not exist).")
    ck_tpl.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    ck_bld = ck_sub.add_parser(
        "build",
        formatter_class=_RAW_HELP,
        help="Validate a filled checks form and save an unapproved candidate model and pending bindings.",
        epilog=(
            "Example:\n"
            "  featureguard checks build --spec spec --file checks.json --reviewer alice --confirm "
            "--candidate-name checks_cand --bindings-name checks_bind --bindings-out bindings.json"
        ),
    )
    ck_bld.add_argument("--spec", dest="spec_name", required=True, help="Saved specification artifact name.")
    ck_bld.add_argument("--file", dest="file_path", required=True, help="Filled checks form JSON file path.")
    ck_bld.add_argument("--reviewer", dest="reviewer", required=True, help="Reviewer ID attribution string.")
    ck_bld.add_argument("--confirm", action="store_true", help="Explicit confirmation required to build checks.")
    ck_bld.add_argument("--candidate-name", dest="candidate_name", required=True, help="New candidate model artifact name.")
    ck_bld.add_argument("--bindings-name", dest="bindings_name", required=True, help="New pending bindings artifact name.")
    ck_bld.add_argument("--bindings-out", dest="bindings_out", required=True, help="Output JSON path for reviewable pending bindings (must not exist).")
    ck_bld.add_argument("--project-path", dest="sub_project_path", default=None, help=_PROJECT_PATH_HELP)

    return parser
