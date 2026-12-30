"""Unit tests for M9.3C.2 CLI help text, examples, prerequisites, and warnings."""

import argparse
import io
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, build_parser, main


def _help_output(argv: list[str], *, cwd: Path) -> str:
    out = io.StringIO()
    err = io.StringIO()
    code = main([*argv, "--help"], stdout=out, stderr=err, cwd=cwd)
    assert code == int(ExitCode.OK), f"{argv} --help failed: {err.getvalue()}"
    return out.getvalue()


class CLIHelpTests(unittest.TestCase):
    def test_root_help_works_without_workspace_and_shows_workflow_and_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            text = _help_output([], cwd=Path(tmp))
            self.assertIn("Typical workflow", text)
            self.assertIn("Examples:", text)
            self.assertIn("featureguard init", text)
            self.assertIn("featureguard verify", text)
            self.assertIn("--json", text)
            self.assertIn("--project-path", text)

    def test_registered_command_groups_unchanged_and_help_succeeds(self) -> None:
        parser = build_parser()
        subparsers_actions = [
            action
            for action in parser._actions
            if isinstance(action, argparse._SubParsersAction)
        ]
        self.assertEqual(len(subparsers_actions), 1)
        self.assertEqual(
            set(subparsers_actions[0].choices.keys()),
            {
                "init",
                "project",
                "doctor",
                "requirements",
                "model",
                "verify",
                "runs",
                "report",
                "bindings",
                "config",
                "code",
                "candidate",
                "diagnose",
                "knowledge",
                "coverage",
                "dashboard",
                "desktop",
                "contract",
                "mapping",
                "checks",
            },
        )

        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp)
            for group in sorted(subparsers_actions[0].choices.keys()):
                text = _help_output([group], cwd=empty)
                self.assertRegex(text, r"Examples?:", msg=f"Missing examples in {group} --help")

    def test_subcommand_help_examples_arguments_and_approval_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp)

            model_approve_help = _help_output(["model", "approve"], cwd=empty)
            self.assertIn("--export-template", model_approve_help)
            self.assertIn("does NOT approve", model_approve_help)
            self.assertIn("--reviewer", model_approve_help)
            self.assertIn("Examples:", model_approve_help)

            model_gen_help = " ".join(_help_output(["model", "generate"], cwd=empty).split())
            self.assertIn("--ai", model_gen_help)
            self.assertIn("model approve", model_gen_help)
            self.assertIn("default: candidate_model", model_gen_help)

            bindings_init_help = _help_output(["bindings", "init"], cwd=empty)
            self.assertIn("/TODO/<transition_id>", bindings_init_help)
            self.assertIn("pending_approval", bindings_init_help)
            self.assertIn("NOT immediately executable", bindings_init_help)

            verify_help = _help_output(["verify"], cwd=empty)
            self.assertIn("--target", verify_help)
            self.assertIn("--no-target", verify_help)
            self.assertIn("never bypasses URL safety", verify_help)
            self.assertIn("--setup-authorized", verify_help)
            self.assertIn("--allow-private-network", verify_help)
            self.assertIn("--explain", verify_help)

            req_review_help = _help_output(["requirements", "review"], cwd=empty)
            self.assertIn("--export-template", req_review_help)
            self.assertIn("--answer-file", req_review_help)
            self.assertIn("Never fabricates answers", req_review_help)

            report_export_help = _help_output(["report", "export"], cwd=empty)
            self.assertIn("--format", report_export_help)
            self.assertIn("--out", report_export_help)
            self.assertIn("--overwrite", report_export_help)


if __name__ == "__main__":
    unittest.main()
