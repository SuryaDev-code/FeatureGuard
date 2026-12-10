"""End-to-end integration tests: M3 Spec -> M2 Runner (local HTTP server) -> M4 Oracle."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
import time
import unittest

from featureguard.llm import LLMRequest, LLMResponse
from featureguard.models import TestSequence, TestStep
from featureguard.oracle import (
    AssertionKind,
    EvaluationContext,
    ImplementationStatus,
    OracleAssertion,
    OracleMapping,
    OracleVerdictKind,
    RequirementBinding,
    SequenceStepScope,
    evaluate_spec,
)
from featureguard.requirements import RequirementStatus, analyze_requirements
from featureguard.runner.config import RunnerLimits
from featureguard.runner.executor import run_sequence


_SECRET_TOKEN = "live-integration-secret-token"


class _ScriptedFakeProvider:
    """Deterministic fake LLMProvider returning scripted JSON requirement candidates."""

    def __init__(self, payloads: list[dict[str, object]]) -> None:
        self._payloads = [json.dumps(item) for item in payloads]

    def generate(self, request: LLMRequest) -> LLMResponse:
        if not self._payloads:
            raise AssertionError("Unexpected extra LLM call.")
        return LLMResponse(
            raw_text=self._payloads.pop(0),
            provider="fake",
            model="fake-local",
            latency_ms=1.0,
        )


class _SampleTargetRESTServer:
    """Controlled loopback HTTP server for end-to-end M2+M3+M4 verification."""

    def __init__(self) -> None:
        orders: dict[str, dict[str, object]] = {}
        next_id = [1]

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length) if length > 0 else b"{}"
                if self.path == "/login":
                    self._send_json(200, {"access_token": _SECRET_TOKEN})
                    return
                if self.path == "/orders":
                    if self.headers.get("Authorization") != f"Bearer {_SECRET_TOKEN}":
                        self._send_json(401, {"detail": "Unauthorized"})
                        return
                    oid = f"ord-{next_id[0]}"
                    next_id[0] += 1
                    orders[oid] = {"order_id": oid, "status": "created"}
                    self._send_json(201, orders[oid])
                    return
                self._send_json(404, {"detail": "Unknown route"})

            def do_DELETE(self) -> None:  # noqa: N802
                if self.path.startswith("/orders/"):
                    oid = self.path.split("/", 2)[2]
                    if oid in orders:
                        # Intentionally contradicts requirement expectation ("cancelled").
                        self._send_json(200, {"order_id": oid, "status": "pending"})
                        return
                    self._send_json(404, {"detail": "Not found"})
                    return
                self._send_json(404, {"detail": "Unknown route"})

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/slow":
                    time.sleep(0.35)
                    self._send_json(200, {"ready": True})
                    return
                self._send_json(404, {"detail": "Unknown route"})

            def _send_json(self, status_code: int, payload: dict[str, object]) -> None:
                body = json.dumps(payload).encode("utf-8")
                try:
                    self.send_response(status_code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass

            def log_message(self, format: str, *args: object) -> None:
                return

        self._server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_SampleTargetRESTServer":
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class TestOracleEndToEndPipeline(unittest.TestCase):
    """End-to-end M3 Spec -> M2 run_sequence -> M4 evaluate_spec integration."""

    def test_m3_spec_m2_runner_m4_oracle_end_to_end(self) -> None:
        doc = (
            "# Orders\r\n"
            "Customer must be authenticated to create an order and receives HTTP 201 with an order_id.\r\n"
            "User can cancel an order and receives status cancelled.\r\n"
            "User can export a summary report.\r\n"
            "User can delete account.\r\n"
        )
        llm_payload = {
            "requirements": [
                {
                    "title": "Create order",
                    "actor": {"text": "Customer", "provenance": "explicit", "excerpt": "Customer"},
                    "preconditions": [
                        {
                            "text": "Customer must be authenticated",
                            "provenance": "explicit",
                            "excerpt": "Customer must be authenticated",
                        }
                    ],
                    "action": {
                        "text": "create an order",
                        "provenance": "explicit",
                        "excerpt": "create an order",
                    },
                    "expected_outcomes": [
                        {
                            "text": "receives HTTP 201",
                            "provenance": "explicit",
                            "excerpt": "receives HTTP 201",
                        },
                        {
                            "text": "with an order_id",
                            "provenance": "explicit",
                            "excerpt": "with an order_id",
                        },
                    ],
                    "constraints": [],
                    "invariants": [],
                    "excerpt": "Customer must be authenticated to create an order and receives HTTP 201 with an order_id.",
                    "status": "clear",
                    "ambiguities": [],
                },
                {
                    "title": "Cancel order",
                    "actor": None,
                    "preconditions": [],
                    "action": {
                        "text": "cancel an order",
                        "provenance": "explicit",
                        "excerpt": "cancel an order",
                    },
                    "expected_outcomes": [
                        {
                            "text": "receives status cancelled",
                            "provenance": "explicit",
                            "excerpt": "receives status cancelled",
                        }
                    ],
                    "constraints": [],
                    "invariants": [],
                    "excerpt": "User can cancel an order and receives status cancelled.",
                    "status": "clear",
                    "ambiguities": [],
                },
                {
                    "title": "Export report",
                    "actor": None,
                    "preconditions": [],
                    "action": {
                        "text": "export a summary report",
                        "provenance": "explicit",
                        "excerpt": "export a summary report",
                    },
                    "expected_outcomes": [
                        {
                            "text": "export a summary report",
                            "provenance": "explicit",
                            "excerpt": "export a summary report",
                        }
                    ],
                    "constraints": [],
                    "invariants": [],
                    "excerpt": "User can export a summary report.",
                    "status": "clear",
                    "ambiguities": [],
                },
                {
                    "title": "Delete account",
                    "actor": None,
                    "preconditions": [],
                    "action": {
                        "text": "delete account",
                        "provenance": "explicit",
                        "excerpt": "delete account",
                    },
                    "expected_outcomes": [],
                    "constraints": [],
                    "invariants": [],
                    "excerpt": "User can delete account.",
                    "status": "needs_clarification",
                    "ambiguities": [
                        {
                            "code": "MISSING_OUTCOME",
                            "message": "Expected deletion response is unspecified.",
                            "question_for_user": "Should deletion return 204 or 200?",
                        }
                    ],
                },
            ],
            "global_invariants": [],
        }

        provider = _ScriptedFakeProvider([llm_payload])
        spec = analyze_requirements(doc, provider, spec_id="spec-e2e", max_repair_attempts=0)
        self.assertEqual(spec.requirements[3].status, RequirementStatus.NEEDS_CLARIFICATION)

        seq_orders = TestSequence(
            sequence_id="seq-orders",
            name="Order create and cancel",
            steps=[
                TestStep(
                    step_id="step-login",
                    method="POST",
                    path="/login",
                    extract_vars={"auth_token": "$.access_token"},
                    expected_status=200,
                ),
                TestStep(
                    step_id="step-create",
                    method="POST",
                    path="/orders",
                    headers={"Authorization": "Bearer {{auth_token}}"},
                    body={"item": "book"},
                    extract_vars={"order_id": "$.order_id"},
                    expected_status=201,
                ),
                TestStep(
                    step_id="step-cancel",
                    method="DELETE",
                    path="/orders/{{order_id}}",
                    expected_status=200,
                ),
            ],
        )
        seq_export = TestSequence(
            sequence_id="seq-export",
            name="Export report timeout",
            steps=[
                TestStep(
                    step_id="step-slow",
                    method="GET",
                    path="/slow",
                    expected_status=200,
                ),
            ],
        )
        sequences = {"seq-orders": seq_orders, "seq-export": seq_export}

        mapping = OracleMapping(
            spec_id=spec.spec_id,
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(
                        SequenceStepScope(
                            sequence_id="seq-orders",
                            setup_step_ids=("step-login",),
                            target_step_ids=("step-create",),
                        ),
                    ),
                    setup_assertions=(
                        OracleAssertion(
                            assertion_id="a-setup-login",
                            requirement_id="REQ-001",
                            claim_ref="preconditions[0]",
                            sequence_id="seq-orders",
                            step_id="step-login",
                            kind=AssertionKind.EXTRACTED_VAR_EXISTS,
                            var_name="auth_token",
                        ),
                    ),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-create-status",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-orders",
                            step_id="step-create",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=201,
                        ),
                        OracleAssertion(
                            assertion_id="a-create-id",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[1]",
                            sequence_id="seq-orders",
                            step_id="step-create",
                            kind=AssertionKind.JSON_FIELD_NOT_EMPTY,
                            json_path="order_id",
                        ),
                    ),
                ),
                RequirementBinding(
                    requirement_id="REQ-002",
                    scopes=(
                        SequenceStepScope(
                            sequence_id="seq-orders",
                            setup_step_ids=("step-login", "step-create"),
                            target_step_ids=("step-cancel",),
                        ),
                    ),
                    setup_assertions=(
                        OracleAssertion(
                            assertion_id="a-r2-setup-1",
                            requirement_id="REQ-002",
                            claim_ref="setup",
                            sequence_id="seq-orders",
                            step_id="step-login",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                        OracleAssertion(
                            assertion_id="a-r2-setup-2",
                            requirement_id="REQ-002",
                            claim_ref="setup",
                            sequence_id="seq-orders",
                            step_id="step-create",
                            kind=AssertionKind.EXTRACTED_VAR_EXISTS,
                            var_name="order_id",
                        ),
                    ),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-cancel-status",
                            requirement_id="REQ-002",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-orders",
                            step_id="step-cancel",
                            kind=AssertionKind.JSON_FIELD_EQUALS,
                            json_path="status",
                            expected="cancelled",
                        ),
                    ),
                ),
                RequirementBinding(
                    requirement_id="REQ-003",
                    scopes=(
                        SequenceStepScope(
                            sequence_id="seq-export",
                            target_step_ids=("step-slow",),
                        ),
                    ),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-export-status",
                            requirement_id="REQ-003",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-export",
                            step_id="step-slow",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                ),
            ),
        )

        with _SampleTargetRESTServer() as server:
            trace_orders = run_sequence(
                server.base_url,
                seq_orders,
                limits=RunnerLimits(request_timeout_s=2.0, total_timeout_s=5.0),
                allow_loopback=True,
            )
            trace_export = run_sequence(
                server.base_url,
                seq_export,
                limits=RunnerLimits(request_timeout_s=0.1, total_timeout_s=1.0),
                allow_loopback=True,
            )

        self.assertFalse(trace_orders.aborted)
        self.assertTrue(trace_export.aborted)

        report = evaluate_spec(
            spec,
            mapping,
            sequences,
            {"seq-orders": trace_orders, "seq-export": trace_export},
            EvaluationContext(run_id="run-e2e-1"),
            report_id="rep-e2e-1",
        )

        by_req = {r.requirement_id: r for r in report.requirement_results}
        self.assertEqual(by_req["REQ-001"].verdict, OracleVerdictKind.PASS)
        self.assertEqual(by_req["REQ-001"].implementation_status, ImplementationStatus.IMPLEMENTED)
        self.assertTrue(by_req["REQ-001"].setup_assertion_results[0].redacted_placeholder_observed)

        self.assertEqual(by_req["REQ-002"].verdict, OracleVerdictKind.FAIL)
        self.assertEqual(by_req["REQ-002"].implementation_status, ImplementationStatus.PARTIALLY_IMPLEMENTED)

        self.assertEqual(by_req["REQ-003"].verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        self.assertEqual(by_req["REQ-003"].implementation_status, ImplementationStatus.UNVERIFIED)

        self.assertEqual(by_req["REQ-004"].verdict, OracleVerdictKind.BLOCKED_BY_SPEC)
        self.assertEqual(by_req["REQ-004"].implementation_status, ImplementationStatus.UNVERIFIED)

        self.assertEqual(report.overall_verdict, OracleVerdictKind.FAIL)
        self.assertEqual(report.run_id, "run-e2e-1")
        self.assertEqual(report.original_text_sha256, spec.original_text_sha256)
        self.assertEqual(report.normalized_text_sha256, spec.normalized_text_sha256)
        self.assertNotIn(_SECRET_TOKEN, repr(report))


if __name__ == "__main__":
    unittest.main()
