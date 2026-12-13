"""Unit tests for M8.6 `featureguard bindings` CLI commands."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main


class TestCLIBindings(unittest.TestCase):
    def test_bindings_import_show_secret_rejection_and_strict_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            main(["init", "BindProj", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO())

            # 1. Valid user-authored bindings + setup JSON
            valid_file = Path(tmp) / "bindings.json"
            valid_file.write_text(
                json.dumps(
                    {
                        "action_bindings": {
                            "schema_version": "1.0",
                            "bindings": {
                                "TR-CREATE": {
                                    "transition_id": "TR-CREATE",
                                    "method": "POST",
                                    "path_template": "/orders",
                                    "headers": {"Authorization": "Bearer {{api_token}}"},
                                    "origin": "user_explicit",
                                    "approval_status": "approved",
                                }
                            },
                        },
                        "initial_setup": {
                            "schema_version": "1.0",
                            "setup_id": "SETUP-1",
                            "initial_values": [],
                            "setup_steps": [],
                            "observe_steps": [],
                        },
                    }
                ),
                encoding="utf-8",
            )

            out_imp = io.StringIO()
            code_imp = main(
                ["--json", "--project-path", str(proj), "bindings", "import", "--file", str(valid_file)],
                stdout=out_imp,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_imp, int(ExitCode.OK))
            imp_data = json.loads(out_imp.getvalue())
            self.assertEqual(imp_data["binding_count"], 1)
            self.assertTrue(imp_data["has_initial_setup"])

            out_show = io.StringIO()
            code_show = main(
                ["--json", "--project-path", str(proj), "bindings", "show"],
                stdout=out_show,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_show, int(ExitCode.OK))
            show_data = json.loads(out_show.getvalue())
            self.assertEqual(show_data["bindings"][0]["transition_id"], "TR-CREATE")
            self.assertEqual(show_data["initial_setup"]["setup_id"], "SETUP-1")

            # 2. Plaintext secret in Authorization header rejected
            bad_secret = Path(tmp) / "bad_secret.json"
            bad_secret.write_text(
                json.dumps(
                    {
                        "action_bindings": {
                            "schema_version": "1.0",
                            "bindings": {
                                "TR-CREATE": {
                                    "transition_id": "TR-CREATE",
                                    "method": "POST",
                                    "path_template": "/orders",
                                    "headers": {"Authorization": "Bearer raw-secret-token"},
                                    "origin": "user_explicit",
                                    "approval_status": "approved",
                                }
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            err_sec = io.StringIO()
            code_sec = main(
                [
                    "--project-path",
                    str(proj),
                    "bindings",
                    "import",
                    "--file",
                    str(bad_secret),
                    "--overwrite",
                ],
                stdout=io.StringIO(),
                stderr=err_sec,
            )
            self.assertNotEqual(code_sec, int(ExitCode.OK))

            # 3. Unknown top-level key rejected (extra="forbid")
            bad_extra = Path(tmp) / "bad_extra.json"
            bad_extra.write_text(
                json.dumps({"action_bindings": {"schema_version": "1.0", "bindings": {}}, "extra": 1}),
                encoding="utf-8",
            )
            code_extra = main(
                [
                    "--project-path",
                    str(proj),
                    "bindings",
                    "import",
                    "--file",
                    str(bad_extra),
                    "--overwrite",
                ],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertNotEqual(code_extra, int(ExitCode.OK))


if __name__ == "__main__":
    unittest.main()
