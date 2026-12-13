"""Unit tests for M8.5 `featureguard verify` CLI command."""

from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest

from featureguard.cli import ExitCode, main
from featureguard.llm.base import LLMRequest, LLMResponse
from featureguard.requirements import ProvenanceKind
from featureguard.services import ModelReviewService
from featureguard.stateflow import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    ElementSupportAssessment,
    SemanticSupportStatus,
    StateEntity,
)


class _ConfigurableHandler(BaseHTTPRequestHandler):
    status_code = 201
    response_body = {"id": "ord-1", "status": "DRAFT"}

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/orders":
            raw = json.dumps(self.response_body).encode("utf-8")
            self.send_response(self.status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def _req_json() -> str:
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


def _model_json() -> str:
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
                    "support_explanation": "Status field.",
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
                    "support_explanation": "Creates order.",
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


def _setup_approved_project(proj: Path) -> None:
    main(["init", "VerProj", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO())
    main(
        ["--project-path", str(proj), "requirements", "analyze"],
        provider_factory=lambda: _FakeProvider(_req_json()),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
        stdin=io.StringIO("A customer can create an order in draft status."),
    )
    main(
        ["--project-path", str(proj), "model", "generate", "spec", "--ai"],
        provider_factory=lambda: _FakeProvider(_model_json()),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    mod_svc = ModelReviewService()
    cand = mod_svc.load_candidate(proj, "candidate_model")
    decisions = {
        f"{a.element_kind}:{a.element_id}": "confirm" for a in cand.element_assessments
    }
    mod_svc.assess_candidate_elements(
        proj,
        "candidate_model",
        reviewer_id="alice",
        decisions=decisions,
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


class TestCLIVerify(unittest.TestCase):
    def test_verify_pass_fail_no_target_and_safety_gates(self) -> None:
        _ConfigurableHandler.status_code = 201
        _ConfigurableHandler.response_body = {"id": "ord-1", "status": "DRAFT"}
        server = ThreadingHTTPServer(("127.0.0.1", 0), _ConfigurableHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                proj = Path(tmp) / "proj"
                _setup_approved_project(proj)

                # 1. Missing target URL without --no-target fails closed
                err_notarget = io.StringIO()
                self.assertEqual(
                    main(["--project-path", str(proj), "verify"], stdout=io.StringIO(), stderr=err_notarget),
                    int(ExitCode.INVALID_USAGE),
                )

                # 2. --no-target compiles cleanly without HTTP execution
                out_nt = io.StringIO()
                code_nt = main(
                    ["--json", "--project-path", str(proj), "verify", "--no-target", "--run-id", "run-nt"],
                    stdout=out_nt,
                    stderr=io.StringIO(),
                )
                self.assertEqual(code_nt, int(ExitCode.OK))
                self.assertEqual(json.loads(out_nt.getvalue())["status"], "compiled_no_target")

                # 3. Successful verification against loopback server
                out_ok = io.StringIO()
                code_ok = main(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "verify",
                        "--target",
                        f"http://127.0.0.1:{port}",
                        "--run-id",
                        "run-pass",
                    ],
                    stdout=out_ok,
                    stderr=io.StringIO(),
                )
                self.assertEqual(code_ok, int(ExitCode.OK))
                data_ok = json.loads(out_ok.getvalue())
                self.assertEqual(data_ok["overall_verdict"], "pass")
                self.assertTrue(data_ok["model_approval_verified"])

                # 4. Buggy app returns 500 -> M4 FAIL -> ExitCode.GENERAL_FAILURE
                _ConfigurableHandler.status_code = 500
                _ConfigurableHandler.response_body = {"error": "boom"}
                out_fail = io.StringIO()
                code_fail = main(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "verify",
                        "--target",
                        f"http://127.0.0.1:{port}",
                        "--run-id",
                        "run-fail",
                    ],
                    stdout=out_fail,
                    stderr=io.StringIO(),
                )
                self.assertEqual(code_fail, int(ExitCode.GENERAL_FAILURE))
                self.assertEqual(json.loads(out_fail.getvalue())["overall_verdict"], "fail")

                # 5. Private network target rejected without opt-in
                err_priv = io.StringIO()
                code_priv = main(
                    [
                        "--project-path",
                        str(proj),
                        "verify",
                        "--target",
                        "http://10.0.0.5:8000",
                        "--run-id",
                        "run-priv",
                    ],
                    stdout=io.StringIO(),
                    stderr=err_priv,
                )
                self.assertEqual(code_priv, int(ExitCode.GENERAL_FAILURE))

                # 6. Missing approval fails closed
                (proj / "approvals" / "approval.json").unlink()
                err_app = io.StringIO()
                code_app = main(
                    [
                        "--project-path",
                        str(proj),
                        "verify",
                        "--target",
                        f"http://127.0.0.1:{port}",
                        "--run-id",
                        "run-noapp",
                    ],
                    stdout=io.StringIO(),
                    stderr=err_app,
                )
                self.assertEqual(code_app, int(ExitCode.PROJECT_INVALID))
        finally:
            server.shutdown()
            server.server_close()

    def test_stale_approval_fails_closed_in_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            _setup_approved_project(proj)

            mod_svc = ModelReviewService()
            cand = mod_svc.load_candidate(proj, "candidate_model")
            assert cand.model is not None
            modified_model = replace(
                cand.model,
                entities=(
                    *cand.model.entities,
                    StateEntity(
                        entity_id="ENT-CUSTOMER",
                        name="Customer",
                        source_claims=(
                            ClaimSourceRef(
                                requirement_id="REQ-001",
                                claim_ref="actor",
                                provenance=ProvenanceKind.EXPLICIT,
                            ),
                        ),
                    ),
                ),
            )
            mod_svc.modify_candidate(
                proj,
                "candidate_model",
                modified_model,
                modified_assessments=[
                    *cand.element_assessments,
                    ElementSupportAssessment(
                        element_kind="entity",
                        element_id="ENT-CUSTOMER",
                        source_claims=(
                            ClaimSourceRef(
                                requirement_id="REQ-001",
                                claim_ref="actor",
                                provenance=ProvenanceKind.EXPLICIT,
                            ),
                        ),
                        semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                        support_explanation="Added customer.",
                    ),
                ],
                overwrite=True,
            )

            out_stale = io.StringIO()
            code_stale = main(
                ["--json", "--project-path", str(proj), "verify", "--no-target", "--run-id", "run-stale"],
                stdout=out_stale,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_stale, int(ExitCode.GENERAL_FAILURE))
            data_stale = json.loads(out_stale.getvalue())
            self.assertFalse(data_stale["model_approval_verified"])


if __name__ == "__main__":
    unittest.main()
