"""Unit tests for M20.7B `featureguard contract` CLI integration."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.project import create_project

_OPENAPI_V1 = {
    "openapi": "3.0.3",
    "info": {"title": "Books API", "version": "1.0.0"},
    "paths": {
        "/books": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["title"],
                                "properties": {"title": {"type": "string", "minLength": 1}},
                            }
                        }
                    }
                },
                "responses": {"201": {"description": "Created"}},
            }
        }
    },
}


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class TestContractCLI(unittest.TestCase):
    def test_help_and_end_to_end_review_export_workflow(self) -> None:
        code, out, _ = _run_cli(["contract", "--help"])
        self.assertEqual(code, int(ExitCode.OK))
        for sub in ("inspect", "list", "show", "drafts", "export-bindings"):
            self.assertIn(sub, out)

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            create_project(proj, "BooksDemo")
            oapi = Path(tmp) / "openapi.json"
            oapi.write_text(json.dumps(_OPENAPI_V1), encoding="utf-8")

            # 1. Inspect & save contract (--json)
            code, out, err = _run_cli(
                ["--json", "--project-path", str(proj), "contract", "inspect", "--file", str(oapi), "--save-as", "books_v1"]
            )
            self.assertEqual(code, int(ExitCode.OK), msg=err)
            insp = json.loads(out)
            self.assertTrue(insp["advisory_only"])
            self.assertEqual(insp["saved_as"], "books_v1")

            # 2. List & show contract
            code, out, _ = _run_cli(["--json", "--project-path", str(proj), "contract", "list"])
            self.assertEqual(code, int(ExitCode.OK))
            self.assertEqual([a["name"] for a in json.loads(out)["artifacts"]], ["books_v1"])

            code, out, _ = _run_cli(["--json", "--project-path", str(proj), "contract", "show", "books_v1"])
            self.assertEqual(code, int(ExitCode.OK))
            self.assertEqual(json.loads(out)["title"], "Books API")

            # 3. Generate & show drafts
            code, out, err = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "contract",
                    "drafts",
                    "generate",
                    "books_v1",
                    "--save-as",
                    "books_drafts",
                ]
            )
            self.assertEqual(code, int(ExitCode.OK), msg=err)
            gen = json.loads(out)
            self.assertTrue(gen["advisory_only"])
            self.assertEqual(gen["saved_as"], "books_drafts")

            code, out, _ = _run_cli(
                ["--json", "--project-path", str(proj), "contract", "drafts", "show", "books_drafts"]
            )
            self.assertEqual(code, int(ExitCode.OK))
            self.assertTrue(len(json.loads(out)["payload_drafts"]) > 0)

            # 4. Export unresolved review template
            tmpl_file = Path(tmp) / "review_template.json"
            code, out, err = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "contract",
                    "drafts",
                    "review",
                    "books_drafts",
                    "--export-template",
                    str(tmpl_file),
                ]
            )
            self.assertEqual(code, int(ExitCode.OK), msg=err)
            tmpl = json.loads(tmpl_file.read_text(encoding="utf-8"))
            self.assertTrue(all(d["decision"] == "unresolved" for d in tmpl["decisions"]))

            # 5. Missing --confirm rejected
            decisions_file = Path(tmp) / "decisions.json"
            approved_ids = {tmpl["decisions"][0]["draft_id"]}
            decisions = [
                {
                    "draft_id": d["draft_id"],
                    "decision": "approve" if d["draft_id"] in approved_ids else "reject",
                }
                for d in tmpl["decisions"]
            ]
            decisions_file.write_text(json.dumps({"decisions": decisions}), encoding="utf-8")

            code, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "contract",
                    "drafts",
                    "review",
                    "books_drafts",
                    "--reviewer",
                    "alice",
                    "--decisions-file",
                    str(decisions_file),
                ]
            )
            self.assertEqual(code, int(ExitCode.INVALID_USAGE))

            # 6. Explicit human review succeeds with --confirm
            code, out, err = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "contract",
                    "drafts",
                    "review",
                    "books_drafts",
                    "--reviewer",
                    "alice",
                    "--decisions-file",
                    str(decisions_file),
                    "--save-as",
                    "books_rev",
                    "--confirm",
                ]
            )
            self.assertEqual(code, int(ExitCode.OK), msg=err)
            rev = json.loads(out)
            self.assertEqual(rev["reviewer_id"], "alice")

            # 7. Export approved-only bindings (non-overwrite enforced)
            exp_file = Path(tmp) / "approved_bindings.json"
            code, out, err = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "contract",
                    "export-bindings",
                    "books_drafts",
                    "--review",
                    "books_rev",
                    "--out",
                    str(exp_file),
                ]
            )
            self.assertEqual(code, int(ExitCode.OK), msg=err)
            exp_meta = json.loads(out)
            self.assertFalse(exp_meta["auto_imported"])
            exp_data = json.loads(exp_file.read_text(encoding="utf-8"))
            exported_ids = {
                d["draft_id"]
                for d in exp_data["approved_payload_drafts"] + exp_data["approved_assertion_drafts"]
            }
            self.assertEqual(exported_ids, approved_ids)

            # Second export without --overwrite fails
            code, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "contract",
                    "export-bindings",
                    "books_drafts",
                    "--review",
                    "books_rev",
                    "--out",
                    str(exp_file),
                ]
            )
            self.assertNotEqual(code, int(ExitCode.OK))

            # Path traversal rejected
            code, _, _ = _run_cli(
                ["--project-path", str(proj), "contract", "show", "../secret"]
            )
            self.assertNotEqual(code, int(ExitCode.OK))

            # Existing bindings/requirements/runs untouched
            for dname in ("requirements", "bindings", "runs"):
                self.assertEqual(list((proj / dname).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
