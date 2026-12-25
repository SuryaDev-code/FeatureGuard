"""End-to-end cross-process verification for M20.7C OpenAPI Contract Intelligence."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from featureguard.cli import ExitCode
from featureguard.project import create_project

_OPENAPI_30 = {
    "openapi": "3.0.3",
    "info": {"title": "Students API (3.0)", "version": "1.0.0"},
    "paths": {
        "/students": {
            "post": {
                "operationId": "createStudent",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["name", "age"],
                                "properties": {
                                    "name": {"type": "string", "minLength": 1, "maxLength": 50},
                                    "age": {"type": "integer", "minimum": 16, "maximum": 120},
                                    "nickname": {"type": "string", "nullable": True},
                                },
                            }
                        }
                    },
                },
                "responses": {
                    "201": {
                        "description": "Created",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["id", "name"],
                                    "properties": {
                                        "id": {"type": "string"},
                                        "name": {"type": "string"},
                                    },
                                }
                            }
                        },
                    }
                },
            }
        }
    },
}

_OPENAPI_31 = {
    "openapi": "3.1.0",
    "info": {"title": "Courses API (3.1)", "version": "2.0.0"},
    "paths": {
        "/courses": {
            "post": {
                "operationId": "createCourse",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["code", "credits"],
                                "properties": {
                                    "code": {"type": "string", "minLength": 2},
                                    "credits": {
                                        "type": "integer",
                                        "exclusiveMinimum": 0,
                                        "exclusiveMaximum": 10,
                                    },
                                    "subtitle": {"type": ["string", "null"]},
                                },
                            }
                        }
                    },
                },
                "responses": {"201": {"description": "Created"}},
            }
        }
    },
}

_OPENAPI_30_V2 = {
    **_OPENAPI_30,
    "info": {"title": "Students API (3.0)", "version": "1.1.0"},
}


def _run_subprocess_cli(argv: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    src_path = str(Path(__file__).resolve().parents[2] / "src")
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing}" if existing else src_path
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from featureguard.cli import main; raise SystemExit(main(sys.argv[1:]))",
            *argv,
        ],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


class TestM20ContractE2E(unittest.TestCase):
    def test_cross_process_workflow_openapi_30_and_31(self) -> None:
        cases = [
            ("openapi30.json", _OPENAPI_30, "students_30", "3.0.3"),
            ("openapi31.json", _OPENAPI_31, "courses_31", "3.1.0"),
        ]
        for filename, spec_doc, prefix, expected_ver in cases:
            with self.subTest(openapi=expected_ver), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                proj = base / "workspace"
                create_project(proj, f"Demo_{prefix}")
                oapi = base / filename
                oapi.write_text(json.dumps(spec_doc), encoding="utf-8")

                # 1. contract inspect --save-as (separate process)
                r1 = _run_subprocess_cli(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "contract",
                        "inspect",
                        "--file",
                        str(oapi),
                        "--save-as",
                        prefix,
                    ],
                    cwd=base,
                )
                self.assertEqual(r1.returncode, int(ExitCode.OK), msg=r1.stderr)
                c_insp = json.loads(r1.stdout)
                self.assertEqual(c_insp["openapi_version"], expected_ver)
                self.assertTrue(c_insp["advisory_only"])
                self.assertEqual(c_insp["saved_as"], prefix)

                # 2. contract list (separate process)
                r2 = _run_subprocess_cli(
                    ["--json", "--project-path", str(proj), "contract", "list"],
                    cwd=base,
                )
                self.assertEqual(r2.returncode, int(ExitCode.OK), msg=r2.stderr)
                self.assertEqual([a["name"] for a in json.loads(r2.stdout)["artifacts"]], [prefix])

                # 3. contract show (separate process)
                r3 = _run_subprocess_cli(
                    ["--json", "--project-path", str(proj), "contract", "show", prefix],
                    cwd=base,
                )
                self.assertEqual(r3.returncode, int(ExitCode.OK), msg=r3.stderr)
                c_show = json.loads(r3.stdout)
                self.assertEqual(c_show["contract_id"], c_insp["contract_id"])
                self.assertEqual(c_show["openapi_version"], expected_ver)

                # 4. contract drafts generate (separate process)
                draft_name = f"{prefix}_drafts"
                r4 = _run_subprocess_cli(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "contract",
                        "drafts",
                        "generate",
                        prefix,
                        "--save-as",
                        draft_name,
                    ],
                    cwd=base,
                )
                self.assertEqual(r4.returncode, int(ExitCode.OK), msg=r4.stderr)
                gen = json.loads(r4.stdout)
                self.assertTrue(gen["advisory_only"])
                self.assertEqual(gen["saved_as"], draft_name)

                # 5. contract drafts show (separate process)
                r5 = _run_subprocess_cli(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "contract",
                        "drafts",
                        "show",
                        draft_name,
                    ],
                    cwd=base,
                )
                self.assertEqual(r5.returncode, int(ExitCode.OK), msg=r5.stderr)
                ds = json.loads(r5.stdout)
                self.assertGreater(len(ds["payload_drafts"]), 0)
                self.assertGreater(len(ds["assertion_drafts"]), 0)

                # 6. contract drafts review --export-template (separate process)
                tmpl_file = base / "template.json"
                r6 = _run_subprocess_cli(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "contract",
                        "drafts",
                        "review",
                        draft_name,
                        "--export-template",
                        str(tmpl_file),
                    ],
                    cwd=base,
                )
                self.assertEqual(r6.returncode, int(ExitCode.OK), msg=r6.stderr)
                tmpl = json.loads(tmpl_file.read_text(encoding="utf-8"))
                self.assertTrue(all(d["decision"] == "unresolved" for d in tmpl["decisions"]))

                # 7. Human edits decision file (mixed approve/reject)
                approved_ids = {
                    ds["payload_drafts"][0]["draft_id"],
                    ds["assertion_drafts"][0]["draft_id"],
                }
                rejected_ids = {d["draft_id"] for d in tmpl["decisions"]} - approved_ids
                self.assertGreater(len(rejected_ids), 0)
                decisions_file = base / "decisions.json"
                decisions_file.write_text(
                    json.dumps(
                        {
                            "decisions": [
                                {
                                    "draft_id": d["draft_id"],
                                    "decision": "approve" if d["draft_id"] in approved_ids else "reject",
                                    "note": "reviewed",
                                }
                                for d in tmpl["decisions"]
                            ]
                        }
                    ),
                    encoding="utf-8",
                )

                # 8. contract drafts review --reviewer ... --confirm (separate process)
                rev_name = f"{prefix}_review"
                r8 = _run_subprocess_cli(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "contract",
                        "drafts",
                        "review",
                        draft_name,
                        "--reviewer",
                        "reviewer-1",
                        "--decisions-file",
                        str(decisions_file),
                        "--save-as",
                        rev_name,
                        "--confirm",
                    ],
                    cwd=base,
                )
                self.assertEqual(r8.returncode, int(ExitCode.OK), msg=r8.stderr)
                rev = json.loads(r8.stdout)
                self.assertEqual(rev["reviewer_id"], "reviewer-1")

                # 9. contract export-bindings (separate process)
                export_file = base / "exported_bindings.json"
                r9 = _run_subprocess_cli(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "contract",
                        "export-bindings",
                        draft_name,
                        "--review",
                        rev_name,
                        "--out",
                        str(export_file),
                    ],
                    cwd=base,
                )
                self.assertEqual(r9.returncode, int(ExitCode.OK), msg=r9.stderr)
                exp_meta = json.loads(r9.stdout)
                self.assertFalse(exp_meta["auto_imported"])

                exported = json.loads(export_file.read_text(encoding="utf-8"))
                self.assertTrue(exported["advisory_only"])
                self.assertFalse(exported["auto_imported"])
                exported_ids = {
                    item["draft_id"]
                    for item in exported["approved_payload_drafts"] + exported["approved_assertion_drafts"]
                }
                self.assertEqual(exported_ids, approved_ids)
                self.assertTrue(exported_ids.isdisjoint(rejected_ids))

                # Phase 4: requirements, bindings, runs remain untouched
                for untouched in ("requirements", "bindings", "runs"):
                    self.assertEqual(list((proj / untouched).iterdir()), [])

                # Phase 3: no unexpected files outside workspace and explicit I/O files
                expected_base_files = {filename, "template.json", "decisions.json", "exported_bindings.json"}
                actual_base_files = {p.name for p in base.iterdir() if p.is_file()}
                self.assertEqual(actual_base_files, expected_base_files)

    def test_approval_security_and_tampering_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = base / "workspace"
            create_project(proj, "SecurityTest")
            oapi = base / "v1.json"
            oapi.write_text(json.dumps(_OPENAPI_30), encoding="utf-8")

            # Seed contract + drafts + template
            self.assertEqual(
                _run_subprocess_cli(
                    ["--project-path", str(proj), "contract", "inspect", "--file", str(oapi), "--save-as", "c1"],
                    cwd=base,
                ).returncode,
                int(ExitCode.OK),
            )
            self.assertEqual(
                _run_subprocess_cli(
                    ["--project-path", str(proj), "contract", "drafts", "generate", "c1", "--save-as", "d1"],
                    cwd=base,
                ).returncode,
                int(ExitCode.OK),
            )
            tmpl_file = base / "tmpl.json"
            self.assertEqual(
                _run_subprocess_cli(
                    ["--project-path", str(proj), "contract", "drafts", "review", "d1", "--export-template", str(tmpl_file)],
                    cwd=base,
                ).returncode,
                int(ExitCode.OK),
            )
            tmpl = json.loads(tmpl_file.read_text(encoding="utf-8"))
            all_ids = [d["draft_id"] for d in tmpl["decisions"]]

            def _try_review(decisions_obj: object, *, reviewer: str | None = "alice", confirm: bool = True, save_as: str = "r_bad"):
                dfile = base / "dec.json"
                dfile.write_text(json.dumps(decisions_obj), encoding="utf-8")
                cmd = ["--project-path", str(proj), "contract", "drafts", "review", "d1", "--decisions-file", str(dfile), "--save-as", save_as]
                if reviewer is not None:
                    cmd.extend(["--reviewer", reviewer])
                if confirm:
                    cmd.append("--confirm")
                return _run_subprocess_cli(cmd, cwd=base)

            # Unresolved fails
            self.assertNotEqual(_try_review({"decisions": tmpl["decisions"]}).returncode, int(ExitCode.OK))
            # Missing decision fails
            partial = [{"draft_id": did, "decision": "approve"} for did in all_ids[:-1]]
            self.assertNotEqual(_try_review({"decisions": partial}).returncode, int(ExitCode.OK))
            # Duplicate draft ID fails
            full = [{"draft_id": did, "decision": "approve"} for did in all_ids]
            self.assertNotEqual(_try_review({"decisions": [*full, full[0]]}).returncode, int(ExitCode.OK))
            # Unknown draft ID fails
            self.assertNotEqual(
                _try_review({"decisions": [*full, {"draft_id": "drf-unknown", "decision": "approve"}]}).returncode,
                int(ExitCode.OK),
            )
            # Invalid decision value fails
            bad_val = [{"draft_id": did, "decision": "maybe"} for did in all_ids]
            self.assertNotEqual(_try_review({"decisions": bad_val}).returncode, int(ExitCode.OK))
            # Missing --confirm fails
            self.assertEqual(_try_review({"decisions": full}, confirm=False).returncode, int(ExitCode.INVALID_USAGE))
            # Missing reviewer fails
            self.assertEqual(_try_review({"decisions": full}, reviewer=None).returncode, int(ExitCode.INVALID_USAGE))
            # Blank reviewer fails
            self.assertNotEqual(_try_review({"decisions": full}, reviewer="   ").returncode, int(ExitCode.OK))

            # Record a valid all-reject review and confirm export contains zero drafts
            r_rej = _try_review({"decisions": [{"draft_id": did, "decision": "reject"} for did in all_ids]}, save_as="r_rej")
            self.assertEqual(r_rej.returncode, int(ExitCode.OK), msg=r_rej.stderr)
            out_rej = base / "rej.json"
            self.assertEqual(
                _run_subprocess_cli(
                    ["--project-path", str(proj), "contract", "export-bindings", "d1", "--review", "r_rej", "--out", str(out_rej)],
                    cwd=base,
                ).returncode,
                int(ExitCode.OK),
            )
            rej_data = json.loads(out_rej.read_text(encoding="utf-8"))
            self.assertEqual(rej_data["approved_payload_drafts"], [])
            self.assertEqual(rej_data["approved_assertion_drafts"], [])

            # Record a valid review for freshness & tampering tests
            r_ok = _try_review({"decisions": full}, save_as="r_ok")
            self.assertEqual(r_ok.returncode, int(ExitCode.OK), msg=r_ok.stderr)

            # Tamper with stored review record -> export fails
            rev_file = proj / "approvals" / "r_ok.json"
            original_rev_bytes = rev_file.read_bytes()
            rev_obj = json.loads(original_rev_bytes.decode("utf-8"))
            if "payload" in rev_obj and isinstance(rev_obj["payload"], dict):
                rev_obj["payload"]["reviewer_id"] = "mallory"
            else:
                rev_obj["reviewer_id"] = "mallory"
            rev_file.write_text(json.dumps(rev_obj), encoding="utf-8")
            self.assertNotEqual(
                _run_subprocess_cli(
                    [
                        "--project-path", str(proj), "contract", "export-bindings",
                        "d1", "--review", "r_ok", "--out", str(base / "should_not_exist.json"),
                    ],
                    cwd=base,
                ).returncode,
                int(ExitCode.OK),
            )
            self.assertFalse((base / "should_not_exist.json").exists())
            rev_file.write_bytes(original_rev_bytes)

            # Unrelated contract cannot reuse r_ok
            oapi_other = base / "other.json"
            oapi_other.write_text(json.dumps(_OPENAPI_31), encoding="utf-8")
            self.assertEqual(
                _run_subprocess_cli(
                    ["--project-path", str(proj), "contract", "inspect", "--file", str(oapi_other), "--save-as", "c_other"],
                    cwd=base,
                ).returncode,
                int(ExitCode.OK),
            )
            self.assertNotEqual(
                _run_subprocess_cli(
                    [
                        "--project-path", str(proj), "contract", "export-bindings",
                        "d1", "--contract", "c_other", "--review", "r_ok",
                        "--out", str(base / "reuse_fail.json"),
                    ],
                    cwd=base,
                ).returncode,
                int(ExitCode.OK),
            )

            # Changing draft set invalidates review
            self.assertEqual(
                _run_subprocess_cli(
                    [
                        "--project-path", str(proj), "contract", "drafts", "generate",
                        "c1", "--save-as", "d1", "--max-total", "2", "--overwrite",
                    ],
                    cwd=base,
                ).returncode,
                int(ExitCode.OK),
            )
            existing_out = base / "existing_export.json"
            existing_out.write_text('{"keep":"original"}', encoding="utf-8")
            fail_exp = _run_subprocess_cli(
                [
                    "--project-path", str(proj), "contract", "export-bindings",
                    "d1", "--review", "r_ok", "--out", str(existing_out), "--overwrite",
                ],
                cwd=base,
            )
            self.assertNotEqual(fail_exp.returncode, int(ExitCode.OK))
            # Export failure must NOT corrupt existing file
            self.assertEqual(existing_out.read_text(encoding="utf-8"), '{"keep":"original"}')

            # Changing contract fingerprint invalidates review
            oapi_v2 = base / "v2.json"
            oapi_v2.write_text(json.dumps(_OPENAPI_30_V2), encoding="utf-8")
            self.assertEqual(
                _run_subprocess_cli(
                    ["--project-path", str(proj), "contract", "inspect", "--file", str(oapi_v2), "--save-as", "c1", "--overwrite"],
                    cwd=base,
                ).returncode,
                int(ExitCode.OK),
            )
            self.assertNotEqual(
                _run_subprocess_cli(
                    [
                        "--project-path", str(proj), "contract", "export-bindings",
                        "d1", "--contract", "c1", "--review", "r_ok", "--out", str(base / "stale_c.json"),
                    ],
                    cwd=base,
                ).returncode,
                int(ExitCode.OK),
            )

    def test_filesystem_safety_external_ref_blocked_and_no_network(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = base / "workspace"
            create_project(proj, "FSSafety")
            oapi = base / "ext.json"
            oapi.write_text(
                json.dumps(
                    {
                        "openapi": "3.0.3",
                        "info": {"title": "ExtRef", "version": "1.0.0"},
                        "paths": {
                            "/x": {
                                "get": {
                                    "responses": {
                                        "200": {
                                            "description": "ok",
                                            "content": {
                                                "application/json": {
                                                    "schema": {"$ref": "https://example.invalid/evil.json"}
                                                }
                                            },
                                        }
                                    }
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            # External $ref must fail closed without any socket connections
            with mock.patch.object(socket, "create_connection", side_effect=AssertionError("Network forbidden")):
                from featureguard.cli import main
                import io

                out, err = io.StringIO(), io.StringIO()
                code = main(
                    ["--json", "--project-path", str(proj), "contract", "inspect", "--file", str(oapi)],
                    stdout=out,
                    stderr=err,
                )
            # Either fails closed or reports an explicit issue — never fetches over network
            if code == int(ExitCode.OK):
                ext_payload = json.loads(out.getvalue())
                self.assertTrue(
                    len(ext_payload.get("issues", [])) > 0,
                    msg="Expected diagnostic issue for blocked external $ref",
                )

            # Path traversal rejected on save-as, show, drafts show
            for argv in (
                ["--project-path", str(proj), "contract", "show", "../escape"],
                ["--project-path", str(proj), "contract", "drafts", "show", "..\\escape"],
            ):
                self.assertNotEqual(_run_subprocess_cli(argv, cwd=base).returncode, int(ExitCode.OK))

            # Workspace untouched after failed commands
            self.assertEqual(list((proj / "artifacts").iterdir()), [])
            self.assertEqual(list((proj / "approvals").iterdir()), [])

            # Optional PyYAML behavior: if missing, yaml input fails cleanly with helpful message
            if importlib.util.find_spec("yaml") is None:
                yml = base / "openapi.yaml"
                yml.write_text("openapi: '3.0.3'\ninfo:\n  title: Y\n  version: '1'\npaths: {}\n", encoding="utf-8")
                ry = _run_subprocess_cli(
                    ["--project-path", str(proj), "contract", "inspect", "--file", str(yml), "--format", "yaml"],
                    cwd=base,
                )
                self.assertNotEqual(ry.returncode, int(ExitCode.OK))
                self.assertIn("yaml", (ry.stdout + ry.stderr).lower())

            # Snapshot check: no extra temp files left in workspace
            snap = _snapshot_tree(proj)
            for rel in snap:
                self.assertFalse(rel.endswith(".tmp"), msg=f"Leftover temp file: {rel}")


if __name__ == "__main__":
    unittest.main()
