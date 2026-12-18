"""Unit tests for M9.3C.1 CLI error clarity, hints, mapping, and JSON compatibility."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import CLIError, ExitCode, main
from featureguard.cli.main import _map_service_error
from featureguard.cli.output import OutputWriter
from featureguard.services.errors import (
    ServiceApprovalError,
    ServiceExecutionError,
    ServiceNotFoundError,
    ServiceValidationError,
)


class CLIErrorContractTests(unittest.TestCase):
    def test_cli_error_backward_compatibility_and_optional_hint(self) -> None:
        err_plain = CLIError("Something failed.", ExitCode.INVALID_USAGE)
        self.assertEqual(err_plain.message, "Something failed.")
        self.assertEqual(err_plain.exit_code, ExitCode.INVALID_USAGE)
        self.assertIsNone(err_plain.hint)

        err_blank = CLIError("Something failed.", ExitCode.INVALID_USAGE, hint="   ")
        self.assertIsNone(err_blank.hint)

        err_hint = CLIError(
            "Missing config.",
            ExitCode.PROJECT_INVALID,
            hint="Run 'featureguard config init'.",
        )
        self.assertEqual(err_hint.hint, "Run 'featureguard config init'.")

    def test_output_writer_renders_hint_only_when_present(self) -> None:
        err_no_hint = io.StringIO()
        OutputWriter(stdout=io.StringIO(), stderr=err_no_hint).error("Plain failure.")
        self.assertIn("[ERROR] Plain failure.", err_no_hint.getvalue())
        self.assertNotIn("[HINT]", err_no_hint.getvalue())

        err_with_hint = io.StringIO()
        OutputWriter(stdout=io.StringIO(), stderr=err_with_hint).error(
            "Plain failure.",
            hint="Try again.",
        )
        self.assertIn("[ERROR] Plain failure.", err_with_hint.getvalue())
        self.assertIn("[HINT] Try again.", err_with_hint.getvalue())


class ServiceErrorMappingTests(unittest.TestCase):
    def test_service_error_mapping_preserves_exit_codes_and_adds_hints(self) -> None:
        cases = [
            (
                ServiceNotFoundError("Candidate model 'cand1' not found in project."),
                ExitCode.PROJECT_INVALID,
                "model generate",
            ),
            (
                ServiceNotFoundError("Bindings artifact 'bindings' not found in project."),
                ExitCode.PROJECT_INVALID,
                "bindings init",
            ),
            (
                ServiceApprovalError(
                    "Assessment template candidate_version 1 does not match candidate version 2."
                ),
                ExitCode.INVALID_USAGE,
                "--export-template",
            ),
            (
                ServiceValidationError("Invalid project config schema_version."),
                ExitCode.PROJECT_INVALID,
                "config validate",
            ),
            (
                ServiceValidationError("Artifact 'out.json' already exists and overwrite=False."),
                ExitCode.INVALID_USAGE,
                "--overwrite",
            ),
            (
                ServiceExecutionError("Ollama provider connection refused on 127.0.0.1:11434."),
                ExitCode.PROVIDER_OR_EXECUTION_ERROR,
                "doctor --check-provider",
            ),
            (
                ServiceExecutionError("Target DNS resolution failed for example.invalid."),
                ExitCode.PROVIDER_OR_EXECUTION_ERROR,
                "hostname",
            ),
            (
                ServiceExecutionError("Blocked private network target URL."),
                ExitCode.PROVIDER_OR_EXECUTION_ERROR,
                "--allow-private-network",
            ),
            (
                ServiceExecutionError("HTTP request timed out after 5s."),
                ExitCode.PROVIDER_OR_EXECUTION_ERROR,
                "responsive",
            ),
        ]
        for exc, expected_code, expected_hint_substr in cases:
            mapped = _map_service_error(exc)
            self.assertEqual(mapped.exit_code, expected_code)
            self.assertIsNotNone(mapped.hint, msg=f"Missing hint for {exc!r}")
            assert mapped.hint is not None
            self.assertIn(expected_hint_substr, mapped.hint)


class CLIHandlerErrorTests(unittest.TestCase):
    def test_missing_workspace_human_and_json_hints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp)
            out_txt, err_txt = io.StringIO(), io.StringIO()
            code_txt = main(
                ["project", "info"],
                stdout=out_txt,
                stderr=err_txt,
                cwd=empty_dir,
            )
            self.assertEqual(code_txt, int(ExitCode.PROJECT_INVALID))
            self.assertIn("[ERROR]", err_txt.getvalue())
            self.assertIn("[HINT]", err_txt.getvalue())
            self.assertIn("featureguard init", err_txt.getvalue())

            out_json, err_json = io.StringIO(), io.StringIO()
            code_json = main(
                ["--json", "project", "info"],
                stdout=out_json,
                stderr=err_json,
                cwd=empty_dir,
            )
            self.assertEqual(code_json, int(ExitCode.PROJECT_INVALID))
            payload = json.loads(out_json.getvalue())
            self.assertEqual(payload["exit_code"], int(ExitCode.PROJECT_INVALID))
            self.assertIn("error", payload)
            self.assertIn("featureguard init", payload["hint"])

    def test_missing_target_and_invalid_json_handlers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            self.assertEqual(
                main(["init", "Demo", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO()),
                int(ExitCode.OK),
            )

            # Missing target on verify
            out_ver = io.StringIO()
            code_ver = main(
                ["--json", "--project-path", str(proj), "verify"],
                stdout=out_ver,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_ver, int(ExitCode.INVALID_USAGE))
            ver_payload = json.loads(out_ver.getvalue())
            self.assertIn("--target", ver_payload["hint"])

            # Invalid JSON on bindings import
            bad_json = root / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            out_bind = io.StringIO()
            code_bind = main(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "bindings",
                    "import",
                    "--file",
                    str(bad_json),
                ],
                stdout=out_bind,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_bind, int(ExitCode.INVALID_USAGE))
            bind_payload = json.loads(out_bind.getvalue())
            self.assertIn("bindings init", bind_payload["hint"])

    def test_unexpected_exception_and_permission_error_safety(self) -> None:
        class _BrokenProjectService:
            def open_project(self, _path: object) -> object:
                raise RuntimeError("secret-token-should-not-leak")

        out_unexp = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            main(["init", "Demo", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO())

            code = main(
                ["--json", "--project-path", str(proj), "project", "info"],
                project_service=_BrokenProjectService(),  # type: ignore[arg-type]
                stdout=out_unexp,
                stderr=io.StringIO(),
            )
            self.assertEqual(code, int(ExitCode.GENERAL_FAILURE))
            payload = json.loads(out_unexp.getvalue())
            self.assertEqual(payload["error"], "Unexpected error (RuntimeError).")
            self.assertNotIn("secret-token-should-not-leak", out_unexp.getvalue())
            self.assertNotIn("hint", payload)

        class _DeniedProjectService:
            def open_project(self, _path: object) -> object:
                raise PermissionError("denied")

        out_perm = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            main(["init", "Demo", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO())
            code_perm = main(
                ["--json", "--project-path", str(proj), "project", "info"],
                project_service=_DeniedProjectService(),  # type: ignore[arg-type]
                stdout=out_perm,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_perm, int(ExitCode.PROVIDER_OR_EXECUTION_ERROR))
            perm_payload = json.loads(out_perm.getvalue())
            self.assertIn("permissions", perm_payload["hint"])


if __name__ == "__main__":
    unittest.main()
