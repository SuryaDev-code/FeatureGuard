"""Unit tests for M8.4 `featureguard requirements` CLI commands."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.llm.base import LLMRequest, LLMResponse


def _extraction_json() -> str:
    return json.dumps(
        {
            "requirements": [
                {
                    "title": "Create order",
                    "excerpt": "A customer can create an order in draft status.",
                    "actor": {
                        "text": "A customer",
                        "provenance": "explicit",
                        "excerpt": "A customer can create",
                    },
                    "preconditions": [],
                    "action": {
                        "text": "create an order",
                        "provenance": "explicit",
                        "excerpt": "create an order",
                    },
                    "expected_outcomes": [
                        {
                            "text": "order is in draft status",
                            "provenance": "explicit",
                            "excerpt": "in draft status",
                        }
                    ],
                    "constraints": [],
                    "invariants": [],
                    "status": "needs_clarification",
                    "ambiguities": [
                        {
                            "code": "AMB-001",
                            "message": "Currency is unspecified.",
                            "question_for_user": "Which currency should orders use?",
                        }
                    ],
                }
            ]
        }
    )


class _FakeReqProvider:
    def __init__(self, payload: str) -> None:
        self._payload = payload

    def generate(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(
            raw_text=self._payload,
            provider="fake",
            model="fake-model",
            latency_ms=1.0,
        )


class TestCLIRequirements(unittest.TestCase):
    def test_analyze_interactive_and_file_list_show_review_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            self.assertEqual(
                main(["init", "ReqProj", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO()),
                int(ExitCode.OK),
            )

            req_text = "A customer can create an order in draft status."
            # 1. Interactive stdin analysis
            out_int = io.StringIO()
            code_int = main(
                ["--project-path", str(proj), "requirements", "analyze", "--spec-name", "spec_int"],
                provider_factory=lambda: _FakeReqProvider(_extraction_json()),
                stdout=out_int,
                stderr=io.StringIO(),
                stdin=io.StringIO(req_text),
            )
            self.assertEqual(code_int, int(ExitCode.OK))
            self.assertIn("Requirements Analyzed", out_int.getvalue())
            self.assertIn("AMB-001", out_int.getvalue())

            # 2. File-based analysis with --json
            req_file = Path(tmp) / "reqs.txt"
            req_file.write_text(req_text, encoding="utf-8")
            out_file = io.StringIO()
            code_file = main(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "requirements",
                    "analyze",
                    "--file",
                    str(req_file),
                    "--spec-name",
                    "spec_file",
                ],
                provider_factory=lambda: _FakeReqProvider(_extraction_json()),
                stdout=out_file,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_file, int(ExitCode.OK))
            data_file = json.loads(out_file.getvalue())
            self.assertEqual(data_file["spec_name"], "spec_file")
            self.assertTrue(data_file["clarification_needed"])

            # 3. List specs
            out_list = io.StringIO()
            code_list = main(
                ["--json", "--project-path", str(proj), "requirements", "list"],
                stdout=out_list,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_list, int(ExitCode.OK))
            listed = json.loads(out_list.getvalue())["specifications"]
            names = {item["spec_name"] for item in listed}
            self.assertEqual(names, {"spec_int", "spec_file"})

            # 4. Show spec
            out_show = io.StringIO()
            code_show = main(
                ["--project-path", str(proj), "requirements", "show", "spec_file"],
                stdout=out_show,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_show, int(ExitCode.OK))
            self.assertIn("[EXPLICIT]", out_show.getvalue())
            self.assertIn("AMB-001", out_show.getvalue())

            # 5. Interactive clarification review
            out_rev = io.StringIO()
            code_rev = main(
                [
                    "--project-path",
                    str(proj),
                    "requirements",
                    "review",
                    "spec_file",
                    "--overwrite",
                ],
                stdout=out_rev,
                stderr=io.StringIO(),
                stdin=io.StringIO("USD\nconstraints\n"),
            )
            self.assertEqual(code_rev, int(ExitCode.OK))
            self.assertIn("Clarifications Applied", out_rev.getvalue())

            # Reload clarified spec and verify CLARIFIED provenance
            out_show2 = io.StringIO()
            self.assertEqual(
                main(
                    ["--json", "--project-path", str(proj), "requirements", "show", "spec_file"],
                    stdout=out_show2,
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )
            shown2 = json.loads(out_show2.getvalue())
            self.assertEqual(len(shown2["clarifications_applied"]), 1)
            self.assertEqual(shown2["requirements"][0]["constraints"][0]["provenance"], "clarified")

            # 6. Tampered persisted spec fails closed
            spec_json_path = proj / "requirements" / "spec_file.json"
            raw = json.loads(spec_json_path.read_text(encoding="utf-8"))
            raw["payload"]["original_text_sha256"] = "0" * 64
            spec_json_path.write_text(json.dumps(raw), encoding="utf-8")

            err_tamper = io.StringIO()
            code_tamper = main(
                ["--project-path", str(proj), "requirements", "show", "spec_file"],
                stdout=io.StringIO(),
                stderr=err_tamper,
            )
            self.assertEqual(code_tamper, int(ExitCode.PROJECT_INVALID))

    def test_missing_file_and_missing_subcommand_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            main(["init", "ErrProj", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO())

            err1 = io.StringIO()
            self.assertEqual(
                main(["--project-path", str(proj), "requirements"], stdout=io.StringIO(), stderr=err1),
                int(ExitCode.INVALID_USAGE),
            )
            err2 = io.StringIO()
            self.assertEqual(
                main(
                    [
                        "--project-path",
                        str(proj),
                        "requirements",
                        "analyze",
                        "--file",
                        str(Path(tmp) / "nonexistent.txt"),
                    ],
                    stdout=io.StringIO(),
                    stderr=err2,
                ),
                int(ExitCode.INVALID_USAGE),
            )


if __name__ == "__main__":
    unittest.main()
