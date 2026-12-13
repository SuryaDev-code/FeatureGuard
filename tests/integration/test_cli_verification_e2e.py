"""End-to-end integration tests for M8.5 CLI verification, runs, and report export."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest

from featureguard.cli import ExitCode, main
from featureguard.llm.base import LLMConnectionError, LLMRequest, LLMResponse
from featureguard.services import ModelReviewService
from featureguard.stateflow import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
)


class _OrdersAppHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/orders":
            raw = json.dumps({"id": "ord-1", "status": "DRAFT"}).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def _req_payload() -> str:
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
                    "status": "clear",
                    "ambiguities": [],
                }
            ]
        }
    )


def _model_payload() -> str:
    return json.dumps(
        {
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
                        }
                    ],
                    "support_explanation": "Creates draft order.",
                }
            ],
            "invariants": [],
        }
    )


class _FakeProvider:
    def __init__(self, text: str) -> None:
        self._text = text

    def generate(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(raw_text=self._text, provider="fake", model="fake-model", latency_ms=1.0)


class _FailingProvider:
    def generate(self, request: LLMRequest) -> LLMResponse:
        raise LLMConnectionError("Ollama unreachable")


class TestCLIVerificationE2E(unittest.TestCase):
    def test_verify_runs_and_report_export_end_to_end(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _OrdersAppHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                proj = Path(tmp) / "e2e"
                self.assertEqual(
                    main(["init", "OrdersE2E", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO()),
                    int(ExitCode.OK),
                )
                self.assertEqual(
                    main(
                        ["--project-path", str(proj), "requirements", "analyze"],
                        provider_factory=lambda: _FakeProvider(_req_payload()),
                        stdout=io.StringIO(),
                        stderr=io.StringIO(),
                        stdin=io.StringIO("A customer can create an order in draft status."),
                    ),
                    int(ExitCode.OK),
                )
                self.assertEqual(
                    main(
                        ["--project-path", str(proj), "model", "generate", "spec", "--ai"],
                        provider_factory=lambda: _FakeProvider(_model_payload()),
                        stdout=io.StringIO(),
                        stderr=io.StringIO(),
                    ),
                    int(ExitCode.OK),
                )

                mod_svc = ModelReviewService()
                cand = mod_svc.load_candidate(proj, "candidate_model")
                decisions = {
                    f"{a.element_kind}:{a.element_id}": "confirm" for a in cand.element_assessments
                }
                assess_file = Path(tmp) / "assess.json"
                assess_file.write_text(json.dumps(decisions), encoding="utf-8")
                self.assertEqual(
                    main(
                        [
                            "--project-path",
                            str(proj),
                            "model",
                            "approve",
                            "candidate_model",
                            "--reviewer",
                            "alice",
                            "--assessments-file",
                            str(assess_file),
                        ],
                        stdout=io.StringIO(),
                        stderr=io.StringIO(),
                    ),
                    int(ExitCode.OK),
                )
                mod_svc.save_bindings(
                    proj,
                    {
                        "TR-CREATE": ActionBinding(
                            transition_id="TR-CREATE",
                            method="POST",
                            path_template="/orders",
                            origin=BindingOrigin.USER_EXPLICIT,
                            approval_status=BindingApprovalStatus.APPROVED,
                        )
                    },
                )

                # 1. Verify with failing explainer -> verification still PASSES and persists RunRecord
                ver_out = io.StringIO()
                ver_code = main(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "verify",
                        "--target",
                        f"http://127.0.0.1:{port}",
                        "--explain",
                        "--run-id",
                        "e2e-run-1",
                    ],
                    provider_factory=_FailingProvider,
                    stdout=ver_out,
                    stderr=io.StringIO(),
                )
                self.assertEqual(ver_code, int(ExitCode.OK))
                ver_data = json.loads(ver_out.getvalue())
                self.assertEqual(ver_data["overall_verdict"], "pass")
                self.assertFalse(ver_data["explanation_available"])

                # 2. Export JSON and Markdown reports
                self.assertEqual(
                    main(
                        ["--project-path", str(proj), "report", "export", "e2e-run-1", "--format", "json"],
                        stdout=io.StringIO(),
                        stderr=io.StringIO(),
                    ),
                    int(ExitCode.OK),
                )
                self.assertEqual(
                    main(
                        ["--project-path", str(proj), "report", "export", "e2e-run-1", "--format", "markdown"],
                        stdout=io.StringIO(),
                        stderr=io.StringIO(),
                    ),
                    int(ExitCode.OK),
                )

                # 3. runs list & runs show
                runs_out = io.StringIO()
                self.assertEqual(
                    main(
                        ["--json", "--project-path", str(proj), "runs", "list"],
                        stdout=runs_out,
                        stderr=io.StringIO(),
                    ),
                    int(ExitCode.OK),
                )
                self.assertEqual(len(json.loads(runs_out.getvalue())["runs"]), 1)

                show_out = io.StringIO()
                self.assertEqual(
                    main(
                        ["--json", "--project-path", str(proj), "runs", "show", "e2e-run-1"],
                        stdout=show_out,
                        stderr=io.StringIO(),
                    ),
                    int(ExitCode.OK),
                )
                show_data = json.loads(show_out.getvalue())
                self.assertEqual(show_data["verification_report"]["overall_verdict"], "pass")
                self.assertEqual(len(show_data["available_reports"]), 2)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
