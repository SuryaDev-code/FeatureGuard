"""Subprocess end-to-end acceptance test for packaged `featureguard` CLI (M8.6)."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile
import threading
import unittest


def _cli_exe() -> str:
    exe_name = "featureguard.exe" if os.name == "nt" else "featureguard"
    candidates: list[Path] = []
    scripts_dir = sysconfig.get_path("scripts")
    if scripts_dir:
        candidates.append(Path(scripts_dir) / exe_name)
    exe_parent = Path(sys.executable).parent / exe_name
    if exe_parent not in candidates:
        candidates.append(exe_parent)
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    checked = ", ".join(str(c) for c in candidates)
    raise FileNotFoundError(
        f"Installed featureguard entry point not found. Checked: {checked}"
    )


class _FakeOllamaHandler(BaseHTTPRequestHandler):
    fail_generate = False

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/api/tags":
            body = json.dumps({"models": [{"name": "fake-llama"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        prompt_body = self.rfile.read(length).decode("utf-8", errors="replace")
        if self.fail_generate:
            self.send_response(503)
            self.end_headers()
            return

        if "counts_by_verdict" in prompt_body:
            payload = {
                "workflow_id": "acc-pass",
                "overall_verdict": "pass",
                "summary": "All verified requirements passed.",
                "requirement_explanations": [
                    {
                        "requirement_id": "REQ-001",
                        "reported_status": "implemented",
                        "explanation": "Observed 201 with DRAFT status and USD currency.",
                        "supporting_evidence_refs": [],
                        "missing_evidence_notes": [],
                    }
                ],
                "limitations": [],
                "recommended_investigations": [],
                "evidence_coverage_notes": [],
            }
        elif "Propose candidate StateFlow structures" in prompt_body:
            payload = {
                "entities": [
                    {
                        "entity_id": "ENT-ORDER",
                        "name": "Order",
                        "source_claims": [
                            {
                                "requirement_id": "REQ-001",
                                "claim_ref": "action",
                                "provenance": "explicit",
                            }
                        ],
                        "support_explanation": "Order entity.",
                    }
                ],
                "variables": [
                    {
                        "var_id": "order.status",
                        "entity_name": "Order",
                        "name": "status",
                        "var_type": "enum",
                        "allowed_values": ["DRAFT"],
                        "source_claims": [
                            {
                                "requirement_id": "REQ-001",
                                "claim_ref": "expected_outcomes[0]",
                                "provenance": "explicit",
                            }
                        ],
                        "support_explanation": "Order status.",
                    }
                ],
                "transitions": [
                    {
                        "transition_id": "TR-CREATE",
                        "name": "Create Order",
                        "entity_name": "Order",
                        "action_claim": {
                            "requirement_id": "REQ-001",
                            "claim_ref": "action",
                            "provenance": "explicit",
                        },
                        "mutations": [
                            {
                                "mutation_id": "M-1",
                                "var_id": "order.status",
                                "operation": "set",
                                "operand": "DRAFT",
                                "source_claim": {
                                    "requirement_id": "REQ-001",
                                    "claim_ref": "expected_outcomes[0]",
                                    "provenance": "explicit",
                                },
                                "support_explanation": "Sets DRAFT.",
                            }
                        ],
                        "lifecycle_effect": {
                            "entity_name": "Order",
                            "operation": "create",
                            "source_claim": {
                                "requirement_id": "REQ-001",
                                "claim_ref": "action",
                                "provenance": "explicit",
                            },
                        },
                        "expected_statuses": [
                            {
                                "status_code": 201,
                                "source_claim": {
                                    "requirement_id": "REQ-001",
                                    "claim_ref": "expected_outcomes[0]",
                                    "provenance": "explicit",
                                },
                            }
                        ],
                        "expected_observations": [
                            {
                                "kind": "json_field_equals",
                                "json_path": "$.status",
                                "expected": "DRAFT",
                                "source_claim": {
                                    "requirement_id": "REQ-001",
                                    "claim_ref": "expected_outcomes[0]",
                                    "provenance": "explicit",
                                },
                            },
                            {
                                "kind": "json_field_equals",
                                "json_path": "$.currency",
                                "expected": "USD",
                                "source_claim": {
                                    "requirement_id": "REQ-001",
                                    "claim_ref": "constraints[0]",
                                    "provenance": "clarified",
                                    "clarification_id": "CLR-001",
                                },
                            },
                        ],
                        "support_explanation": "Creates draft order.",
                    }
                ],
                "invariants": [],
            }
        else:
            payload = {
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
                                "message": "Currency unspecified.",
                                "question_for_user": "Which currency should orders use?",
                            }
                        ],
                    }
                ]
            }

        resp = json.dumps(
            {
                "model": "fake-llama",
                "message": {
                    "role": "assistant",
                    "content": json.dumps(payload),
                },
                "done": True,
                "done_reason": "stop",
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, format: str, *args: object) -> None:
        return


class _TargetAppHandler(BaseHTTPRequestHandler):
    mode = "pass"  # "pass" | "fail" | "insufficient"

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/setup":
            body = json.dumps({"ready": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/orders":
            if self.mode == "pass":
                body = json.dumps({"id": "o-1", "status": "DRAFT", "currency": "USD"}).encode("utf-8")
                self.send_response(201)
            elif self.mode == "fail":
                body = json.dumps({"error": "internal error"}).encode("utf-8")
                self.send_response(500)
            else:
                # Abort connection without response so M2 records transport error -> INSUFFICIENT_EVIDENCE
                self.close_connection = True
                return
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def _run_cli(
    exe: str,
    args: list[str],
    *,
    env: dict[str, str],
    cwd: Path,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [exe, *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class TestCLIAcceptanceSubprocess(unittest.TestCase):
    def test_complete_packaged_cli_acceptance_workflow(self) -> None:
        exe = _cli_exe()
        _FakeOllamaHandler.fail_generate = False
        _TargetAppHandler.mode = "pass"

        ollama_srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeOllamaHandler)
        ollama_port = ollama_srv.server_address[1]
        app_srv = ThreadingHTTPServer(("127.0.0.1", 0), _TargetAppHandler)
        app_port = app_srv.server_address[1]

        t1 = threading.Thread(target=ollama_srv.serve_forever, daemon=True)
        t2 = threading.Thread(target=app_srv.serve_forever, daemon=True)
        t1.start()
        t2.start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                global_cfg = tmp_path / "global_config.json"
                global_cfg.write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "default_provider": "ollama",
                            "default_model": "fake-llama",
                            "ollama_base_url": f"http://127.0.0.1:{ollama_port}",
                            "ollama_timeout_s": 10.0,
                        }
                    ),
                    encoding="utf-8",
                )
                env = dict(os.environ)
                env["FEATUREGUARD_GLOBAL_CONFIG"] = str(global_cfg)
                proj = tmp_path / "acc_proj"

                # 1. Help & doctor outside repo
                h_res = _run_cli(exe, ["--help"], env=env, cwd=tmp_path)
                self.assertEqual(h_res.returncode, 0, h_res.stderr)

                # 2. Init
                init_res = _run_cli(
                    exe,
                    ["--json", "init", "AccApp", "--path", str(proj)],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(init_res.returncode, 0, init_res.stderr)

                # 3. Doctor with fake Ollama health check
                doc_res = _run_cli(
                    exe,
                    ["--json", "--project-path", str(proj), "doctor", "--check-provider"],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(doc_res.returncode, 0, doc_res.stderr)
                self.assertTrue(json.loads(doc_res.stdout)["healthy"])

                # 4. Requirements analyze + clarification
                req_file = tmp_path / "reqs.txt"
                req_file.write_text("A customer can create an order in draft status.", encoding="utf-8")
                an_res = _run_cli(
                    exe,
                    ["--json", "--project-path", str(proj), "requirements", "analyze", "--file", str(req_file)],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(an_res.returncode, 0, an_res.stdout + an_res.stderr)

                ans_file = tmp_path / "answers.json"
                ans_file.write_text(
                    json.dumps(
                        [
                            {
                                "clarification_id": "CLR-001",
                                "requirement_id": "REQ-001",
                                "question": "Which currency should orders use?",
                                "answer": "USD",
                                "target_field": "constraints",
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
                rev_res = _run_cli(
                    exe,
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "requirements",
                        "review",
                        "spec",
                        "--answer-file",
                        str(ans_file),
                        "--overwrite",
                    ],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(rev_res.returncode, 0, rev_res.stderr)

                # 5. Model generate --ai + inspect + approve
                gen_res = _run_cli(
                    exe,
                    ["--json", "--project-path", str(proj), "model", "generate", "spec", "--ai"],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(gen_res.returncode, 0, gen_res.stderr)

                insp_res = _run_cli(
                    exe,
                    ["--json", "--project-path", str(proj), "model", "inspect", "candidate_model"],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(insp_res.returncode, 0, insp_res.stderr)
                insp_data = json.loads(insp_res.stdout)
                self.assertGreater(len(insp_data["element_assessments"]), 0, gen_res.stdout)
                decisions = {
                    f"{a['element_kind']}:{a['element_id']}": "confirm"
                    for a in insp_data["element_assessments"]
                }
                assess_file = tmp_path / "assess.json"
                assess_file.write_text(json.dumps(decisions), encoding="utf-8")

                app_res = _run_cli(
                    exe,
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "model",
                        "approve",
                        "candidate_model",
                        "--reviewer",
                        "acc-reviewer",
                        "--assessments-file",
                        str(assess_file),
                    ],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(app_res.returncode, 0, app_res.stdout + app_res.stderr)
                self.assertTrue(json.loads(app_res.stdout)["is_valid"])

                # 6. Import ActionBindings + InitialStateSetup
                bind_file = tmp_path / "bindings.json"
                bind_file.write_text(
                    json.dumps(
                        {
                            "action_bindings": {
                                "schema_version": "1.0",
                                "bindings": {
                                    "TR-CREATE": {
                                        "transition_id": "TR-CREATE",
                                        "method": "POST",
                                        "path_template": "/orders",
                                        "origin": "user_explicit",
                                        "approval_status": "approved",
                                    }
                                },
                            },
                            "initial_setup": {
                                "schema_version": "1.0",
                                "setup_id": "SETUP-ACC",
                                "initial_values": [],
                                "setup_steps": [
                                    {
                                        "setup_step_id": "S-1",
                                        "method": "POST",
                                        "path": "/setup",
                                        "headers": {},
                                        "body": {},
                                        "extract_vars": {},
                                        "verification_checks": [
                                            {
                                                "kind": "json_field_equals",
                                                "json_path": "$.ready",
                                                "expected": True,
                                                "source_claim": {
                                                    "requirement_id": "REQ-001",
                                                    "claim_ref": "expected_outcomes[0]",
                                                    "provenance": "explicit",
                                                },
                                            }
                                        ],
                                    }
                                ],
                                "observe_steps": [],
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                bnd_res = _run_cli(
                    exe,
                    ["--json", "--project-path", str(proj), "bindings", "import", "--file", str(bind_file)],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(bnd_res.returncode, 0, bnd_res.stderr)

                # 7. Verify PASS with --setup-authorized and --explain
                pass_res = _run_cli(
                    exe,
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "verify",
                        "--target",
                        f"http://127.0.0.1:{app_port}",
                        "--setup-authorized",
                        "--explain",
                        "--run-id",
                        "acc-pass",
                    ],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(pass_res.returncode, 0, pass_res.stderr + pass_res.stdout)
                pass_data = json.loads(pass_res.stdout)
                self.assertEqual(pass_data["overall_verdict"], "pass")
                self.assertTrue(
                    pass_data["explanation_available"],
                    msg=(proj / "runs" / "acc-pass.json").read_text(encoding="utf-8"),
                )

                # 8. Verify FAIL on buggy app
                _TargetAppHandler.mode = "fail"
                fail_res = _run_cli(
                    exe,
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "verify",
                        "--target",
                        f"http://127.0.0.1:{app_port}",
                        "--setup-authorized",
                        "--run-id",
                        "acc-fail",
                    ],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(fail_res.returncode, 1)
                self.assertEqual(json.loads(fail_res.stdout)["overall_verdict"], "fail")

                # 9. Verify INSUFFICIENT_EVIDENCE when response body is unreadable/non-JSON
                _TargetAppHandler.mode = "insufficient"
                ins_res = _run_cli(
                    exe,
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "verify",
                        "--target",
                        f"http://127.0.0.1:{app_port}",
                        "--setup-authorized",
                        "--run-id",
                        "acc-insuff",
                    ],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(ins_res.returncode, 1)
                self.assertEqual(json.loads(ins_res.stdout)["overall_verdict"], "insufficient_evidence")

                # 10. Verify explanation failure preserves M4 PASS
                _TargetAppHandler.mode = "pass"
                _FakeOllamaHandler.fail_generate = True
                exp_fail_res = _run_cli(
                    exe,
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "verify",
                        "--target",
                        f"http://127.0.0.1:{app_port}",
                        "--setup-authorized",
                        "--explain",
                        "--run-id",
                        "acc-exp-fail",
                    ],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(exp_fail_res.returncode, 0, exp_fail_res.stderr)
                exp_fail_data = json.loads(exp_fail_res.stdout)
                self.assertEqual(exp_fail_data["overall_verdict"], "pass")
                self.assertFalse(exp_fail_data["explanation_available"])

                # 11. Runs list, show, and report exports
                list_res = _run_cli(
                    exe,
                    ["--json", "--project-path", str(proj), "runs", "list"],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(list_res.returncode, 0)
                self.assertEqual(len(json.loads(list_res.stdout)["runs"]), 4)

                rep_json = _run_cli(
                    exe,
                    ["--project-path", str(proj), "report", "export", "acc-pass", "--format", "json"],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(rep_json.returncode, 0, rep_json.stderr)

                rep_md = _run_cli(
                    exe,
                    ["--project-path", str(proj), "report", "export", "acc-pass", "--format", "markdown"],
                    env=env,
                    cwd=tmp_path,
                )
                self.assertEqual(rep_md.returncode, 0, rep_md.stderr)
                md_text = (proj / "reports" / "acc-pass_report.md").read_text(encoding="utf-8")
                self.assertIn("AUTHORITATIVE VERIFICATION RESULTS", md_text)
                self.assertIn("AI-GENERATED EXPLANATION (Non-Authoritative)", md_text)
        finally:
            ollama_srv.shutdown()
            ollama_srv.server_close()
            app_srv.shutdown()
            app_srv.server_close()


if __name__ == "__main__":
    unittest.main()
