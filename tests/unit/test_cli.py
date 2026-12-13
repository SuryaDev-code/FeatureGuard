"""Unit tests for M8.3 FeatureGuard CLI Foundation & Diagnostics."""

import ast
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock

from featureguard.cli import ExitCode, main
from featureguard.llm.base import LLMRequest, LLMResponse, ProviderHealthResult
from featureguard.project import PROJECT_MANIFEST_FILENAME
from featureguard.services import DoctorCheckItem, DoctorReport, ProjectService


class _FakeHealthProvider:
    def __init__(self, *, healthy: bool = True) -> None:
        self._healthy = healthy

    def generate(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(raw_text="{}", provider="fake", model="fake-model", latency_ms=1.0)

    def check_health(self) -> ProviderHealthResult:
        return ProviderHealthResult(
            provider="fake",
            model="fake-model",
            server_reachable=self._healthy,
            model_available=self._healthy,
            detail="ok" if self._healthy else "unreachable",
        )


class TestCLIUnit(unittest.TestCase):
    def test_cli_help_and_invalid_commands(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        code = main(["--help"], stdout=out, stderr=err)
        self.assertEqual(code, int(ExitCode.OK))
        self.assertIn("featureguard", out.getvalue())

        out = io.StringIO()
        err = io.StringIO()
        code = main(["unknown-cmd"], stdout=out, stderr=err)
        self.assertEqual(code, int(ExitCode.INVALID_USAGE))
        self.assertIn("[ERROR]", err.getvalue())

        out = io.StringIO()
        err = io.StringIO()
        code = main(["project"], stdout=out, stderr=err)
        self.assertEqual(code, int(ExitCode.INVALID_USAGE))

        out = io.StringIO()
        err = io.StringIO()
        code = main([], stdout=out, stderr=err)
        self.assertEqual(code, int(ExitCode.INVALID_USAGE))

    def test_init_and_duplicate_init_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            out = io.StringIO()
            err = io.StringIO()
            code = main(
                ["init", "DemoApp", "--description", "Sample app"],
                stdout=out,
                stderr=err,
                cwd=cwd,
            )
            self.assertEqual(code, int(ExitCode.OK))
            self.assertIn("Project Initialized", out.getvalue())
            self.assertIn("Sample app", out.getvalue())
            self.assertTrue((cwd / "DemoApp" / PROJECT_MANIFEST_FILENAME).exists())

            # Duplicate init must fail cleanly and never overwrite
            out2 = io.StringIO()
            err2 = io.StringIO()
            code2 = main(["init", "DemoApp"], stdout=out2, stderr=err2, cwd=cwd)
            self.assertEqual(code2, int(ExitCode.INVALID_USAGE))
            self.assertIn("[ERROR]", err2.getvalue())

            # Blank project name rejected
            out3 = io.StringIO()
            err3 = io.StringIO()
            code3 = main(["init", "   "], stdout=out3, stderr=err3, cwd=cwd)
            self.assertEqual(code3, int(ExitCode.INVALID_USAGE))

    def test_project_selection_missing_explicit_and_conflicting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp) / "empty"
            empty_dir.mkdir()

            out = io.StringIO()
            err = io.StringIO()
            code = main(["project", "info"], stdout=out, stderr=err, cwd=empty_dir)
            self.assertEqual(code, int(ExitCode.PROJECT_INVALID))
            self.assertIn("Pass --project-path", err.getvalue())

            proj_dir = Path(tmp) / "myproj"
            self.assertEqual(
                main(["init", "MyProj", "--path", str(proj_dir)], stdout=io.StringIO(), stderr=io.StringIO()),
                int(ExitCode.OK),
            )

            # Global --project-path
            out_g = io.StringIO()
            code_g = main(
                ["--project-path", str(proj_dir), "project", "info"],
                stdout=out_g,
                stderr=io.StringIO(),
                cwd=empty_dir,
            )
            self.assertEqual(code_g, int(ExitCode.OK))
            self.assertIn("MyProj", out_g.getvalue())
            self.assertIn("requirements: present", out_g.getvalue())

            # Subcommand --project-path
            out_s = io.StringIO()
            code_s = main(
                ["project", "info", "--project-path", str(proj_dir)],
                stdout=out_s,
                stderr=io.StringIO(),
                cwd=empty_dir,
            )
            self.assertEqual(code_s, int(ExitCode.OK))
            self.assertIn("MyProj", out_s.getvalue())

            # Conflicting --project-path
            err_c = io.StringIO()
            code_c = main(
                [
                    "--project-path",
                    str(proj_dir),
                    "project",
                    "info",
                    "--project-path",
                    str(empty_dir),
                ],
                stdout=io.StringIO(),
                stderr=err_c,
            )
            self.assertEqual(code_c, int(ExitCode.INVALID_USAGE))

    def test_project_validate_valid_and_corrupted_json_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj_dir = Path(tmp) / "valproj"
            main(["init", "ValProj", "--path", str(proj_dir)], stdout=io.StringIO(), stderr=io.StringIO())

            out_ok = io.StringIO()
            code_ok = main(
                ["--json", "--project-path", str(proj_dir), "project", "validate"],
                stdout=out_ok,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_ok, int(ExitCode.OK))
            data_ok = json.loads(out_ok.getvalue())
            self.assertTrue(data_ok["is_valid"])

            # Corrupt manifest JSON
            (proj_dir / PROJECT_MANIFEST_FILENAME).write_text("{corrupt", encoding="utf-8")
            out_bad = io.StringIO()
            code_bad = main(
                ["--json", "--project-path", str(proj_dir), "project", "validate"],
                stdout=out_bad,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_bad, int(ExitCode.PROJECT_INVALID))
            data_bad = json.loads(out_bad.getvalue())
            self.assertFalse(data_bad["is_valid"])
            self.assertTrue(len(data_bad["issues"]) >= 1)

    def test_doctor_valid_invalid_and_provider_health(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj_dir = Path(tmp) / "docproj"
            main(["init", "DocProj", "--path", str(proj_dir)], stdout=io.StringIO(), stderr=io.StringIO())

            # Valid project, no provider check
            out1 = io.StringIO()
            code1 = main(
                ["--project-path", str(proj_dir), "doctor"],
                stdout=out1,
                stderr=io.StringIO(),
            )
            self.assertEqual(code1, int(ExitCode.OK))
            text1 = out1.getvalue()
            self.assertIn("=== Runtime ===", text1)
            self.assertIn("=== FeatureGuard Installation / Version ===", text1)
            self.assertIn("=== Project Workspace ===", text1)
            self.assertIn("=== Configuration ===", text1)
            self.assertIn("=== Provider Health ===", text1)
            self.assertIn("=== Warnings and Errors ===", text1)

            # Healthy provider check + JSON
            out2 = io.StringIO()
            code2 = main(
                ["--json", "--project-path", str(proj_dir), "doctor", "--check-provider"],
                stdout=out2,
                stderr=io.StringIO(),
                provider_factory=lambda: _FakeHealthProvider(healthy=True),
            )
            self.assertEqual(code2, int(ExitCode.OK))
            d2 = json.loads(out2.getvalue())
            self.assertTrue(d2["healthy"])
            self.assertTrue(d2["provider_health"]["server_reachable"])

            # Unhealthy provider check
            out3 = io.StringIO()
            code3 = main(
                ["--project-path", str(proj_dir), "doctor", "--check-provider"],
                stdout=out3,
                stderr=io.StringIO(),
                provider_factory=lambda: _FakeHealthProvider(healthy=False),
            )
            self.assertEqual(code3, int(ExitCode.PROVIDER_OR_EXECUTION_ERROR))

            # Invalid project
            (proj_dir / PROJECT_MANIFEST_FILENAME).unlink()
            out4 = io.StringIO()
            code4 = main(
                ["--project-path", str(proj_dir), "doctor"],
                stdout=out4,
                stderr=io.StringIO(),
            )
            self.assertEqual(code4, int(ExitCode.PROJECT_INVALID))

    def test_secret_safe_unexpected_and_permission_error_handling(self) -> None:
        mock_proj = MagicMock(spec=ProjectService)
        mock_proj.create_project.side_effect = RuntimeError("internal detail with SECRET=abc123")
        err = io.StringIO()
        code = main(
            ["init", "FailProj"],
            project_service=mock_proj,
            stdout=io.StringIO(),
            stderr=err,
        )
        self.assertEqual(code, int(ExitCode.GENERAL_FAILURE))
        self.assertIn("Unexpected error (RuntimeError).", err.getvalue())
        self.assertNotIn("SECRET=abc123", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

        mock_proj2 = MagicMock(spec=ProjectService)
        mock_proj2.create_project.side_effect = PermissionError("denied")
        err2 = io.StringIO()
        code2 = main(
            ["init", "PermProj"],
            project_service=mock_proj2,
            stdout=io.StringIO(),
            stderr=err2,
        )
        self.assertEqual(code2, int(ExitCode.PROVIDER_OR_EXECUTION_ERROR))
        self.assertIn("permission denied", err2.getvalue().lower())

    def test_cli_delegates_to_services_without_direct_engine_imports(self) -> None:
        mock_doc = MagicMock()
        mock_doc.run_doctor.return_value = DoctorReport(
            healthy=True,
            python_version="3.14.3",
            featureguard_version="0.1.0",
            supported_schemas={"project": "1.0", "domain": "1.0"},
            project_valid=None,
            provider_health=None,
            checks=(DoctorCheckItem(name="python_runtime", status="ok", detail="Python 3.14.3"),),
        )
        code = main(["doctor"], doctor_service=mock_doc, stdout=io.StringIO(), stderr=io.StringIO())
        self.assertEqual(code, int(ExitCode.OK))
        mock_doc.run_doctor.assert_called_once()

        # Verify CLI package never imports internal engines directly
        cli_root = Path(__file__).resolve().parents[2] / "src" / "featureguard" / "cli"
        forbidden = {
            "featureguard.runner",
            "featureguard.oracle",
            "featureguard.stateflow",
            "featureguard.requirements",
            "featureguard.code_intel",
            "featureguard.orchestrator",
            "featureguard.explainer",
            "featureguard.project",
        }
        for py_file in cli_root.rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for prefix in forbidden:
                            self.assertFalse(
                                alias.name.startswith(prefix),
                                f"{py_file} must not import {alias.name}",
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    for prefix in forbidden:
                        self.assertFalse(
                            node.module.startswith(prefix),
                            f"{py_file} must not import from {node.module}",
                        )


if __name__ == "__main__":
    unittest.main()
