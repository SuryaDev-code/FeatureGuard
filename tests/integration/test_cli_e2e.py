"""End-to-end integration tests for M8.3 FeatureGuard CLI."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.llm.base import LLMRequest, LLMResponse, ProviderHealthResult


class _FakeOllamaHealthProvider:
    def generate(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(raw_text="{}", provider="ollama", model="llama3", latency_ms=1.0)

    def check_health(self) -> ProviderHealthResult:
        return ProviderHealthResult(
            provider="ollama",
            model="llama3",
            server_reachable=True,
            model_available=True,
            detail="ready",
        )


class TestCLIEndToEnd(unittest.TestCase):
    def test_cli_init_info_validate_and_doctor_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "store-app"

            # 1. init --json
            init_out = io.StringIO()
            init_code = main(
                ["--json", "init", "StoreApp", "--path", str(workspace)],
                stdout=init_out,
                stderr=io.StringIO(),
            )
            self.assertEqual(init_code, int(ExitCode.OK))
            init_payload = json.loads(init_out.getvalue())
            self.assertEqual(init_payload["status"], "created")
            self.assertEqual(init_payload["project_name"], "StoreApp")

            # 2. project info (discovered from cwd)
            info_out = io.StringIO()
            info_code = main(
                ["--json", "project", "info"],
                stdout=info_out,
                stderr=io.StringIO(),
                cwd=workspace,
            )
            self.assertEqual(info_code, int(ExitCode.OK))
            info_payload = json.loads(info_out.getvalue())
            self.assertEqual(info_payload["project_name"], "StoreApp")
            self.assertTrue(all(info_payload["directories"].values()))

            # 3. project validate
            val_out = io.StringIO()
            val_code = main(
                ["project", "validate", "--project-path", str(workspace)],
                stdout=val_out,
                stderr=io.StringIO(),
            )
            self.assertEqual(val_code, int(ExitCode.OK))
            self.assertIn("Project workspace is valid.", val_out.getvalue())

            # 4. doctor --check-provider
            doc_out = io.StringIO()
            doc_code = main(
                ["--json", "--project-path", str(workspace), "doctor", "--check-provider"],
                stdout=doc_out,
                stderr=io.StringIO(),
                provider_factory=_FakeOllamaHealthProvider,
            )
            self.assertEqual(doc_code, int(ExitCode.OK))
            doc_payload = json.loads(doc_out.getvalue())
            self.assertTrue(doc_payload["healthy"])
            self.assertTrue(doc_payload["project_valid"])
            self.assertTrue(doc_payload["provider_health"]["model_available"])


if __name__ == "__main__":
    unittest.main()
