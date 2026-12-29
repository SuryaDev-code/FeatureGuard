"""End-to-end integration tests: M3 -> StateFlow -> Compiler -> M2 Runner -> M4 Oracle."""

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
import time
import unittest

from featureguard.oracle.evaluator import evaluate_spec
from featureguard.oracle.models import (
    AssertionKind,
    ImplementationStatus,
    OracleVerdictKind,
)
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.runner.config import RunnerLimits
from featureguard.runner.executor import run_sequence
from featureguard.stateflow import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    ComparisonOp,
    EntityLifecycleEffect,
    EntityLifecycleOp,
    ExpectedStatusSpec,
    InitialStateSetup,
    InitialValueSourceKind,
    InitialValueSpec,
    MutationOp,
    ObservationExpectation,
    ScenarioCategory,
    SetupStepBinding,
    StateCondition,
    StateEntity,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    StateVarType,
    build_dependency_graph,
    compile_scenarios,
    generate_scenarios,
)


def _span(text: str = "excerpt") -> SourceSpan:
    return SourceSpan(0, len(text), 1, 1, text)


def _claim(text: str) -> ProvenancedClaim:
    return ProvenancedClaim(text, ProvenanceKind.EXPLICIT, _span(text))


def _ref(req_id: str, ref: str) -> ClaimSourceRef:
    return ClaimSourceRef(req_id, ref, ProvenanceKind.EXPLICIT)


class _ControlledOrderRESTServer:
    """In-process loopback HTTP server simulating an order/inventory REST app."""

    def __init__(
        self,
        *,
        buggy_cancel: bool = False,
        slow_cancel_s: float = 0.0,
        fail_setup: bool = False,
    ) -> None:
        self.received_paths: list[str] = []
        orders: dict[str, dict[str, object]] = {}
        next_num = [42]

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                self._handle()

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                _ = json.loads(raw.decode("utf-8")) if raw else {}
                outer_self.received_paths.append(self.path)

                if self.path == "/seed-items":
                    if fail_setup:
                        self._send_json(500, {"error": "seed failed"})
                        return
                    self._send_json(201, {"seeded": True})
                    return

                if self.path == "/orders":
                    oid = f"ord-{next_num[0]}"
                    next_num[0] += 1
                    orders[oid] = {"id": oid, "status": "active"}
                    self._send_json(201, orders[oid])
                    return

                if self.path.startswith("/orders/") and self.path.endswith("/cancel"):
                    if slow_cancel_s > 0:
                        time.sleep(slow_cancel_s)
                    oid = self.path.split("/")[2]
                    if oid not in orders:
                        self._send_json(404, {"detail": "Order not found"})
                        return
                    if buggy_cancel:
                        # Defect: leaves status as 'active' instead of 'cancelled'
                        self._send_json(200, {"id": oid, "status": "active"})
                        return
                    orders[oid]["status"] = "cancelled"
                    self._send_json(200, orders[oid])
                    return

                self._send_json(404, {"detail": "Unknown route"})

            def _send_json(self, status: int, payload: object) -> None:
                encoded = json.dumps(payload).encode("utf-8")
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(encoded)))
                    self.end_headers()
                    self.wfile.write(encoded)
                except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                    return

            def log_message(self, format: str, *args: object) -> None:
                return

        outer_self = self
        self._server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_ControlledOrderRESTServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5.0)


def _build_e2e_artifacts(*, with_setup_step: bool = False):
    digest = hashlib.sha256(b"e2e-spec").hexdigest()
    req1 = AtomicRequirement(
        requirement_id="REQ-001",
        title="Purchase product",
        actor=_claim("Customer"),
        preconditions=(_claim("Product inventory >= 1"),),
        action=_claim("Purchase product"),
        expected_outcomes=(_claim("Returns 201 and creates active order"),),
        constraints=(),
        invariants=(),
        source_span=_span("Purchase product"),
        status=RequirementStatus.CLEAR,
    )
    req2 = AtomicRequirement(
        requirement_id="REQ-002",
        title="Cancel order",
        actor=_claim("Customer"),
        preconditions=(_claim("Order is active"),),
        action=_claim("Cancel order"),
        expected_outcomes=(_claim("Order status becomes cancelled"),),
        constraints=(),
        invariants=(),
        source_span=_span("Cancel order"),
        status=RequirementStatus.CLEAR,
    )
    spec = ExpectedBehaviourSpec("spec-e2e", digest, digest, (req1, req2))

    r1_act = _ref("REQ-001", "action")
    r1_pre = _ref("REQ-001", "preconditions[0]")
    r1_out0 = _ref("REQ-001", "expected_outcomes[0]")
    r2_act = _ref("REQ-002", "action")
    r2_pre = _ref("REQ-002", "preconditions[0]")
    r2_out0 = _ref("REQ-002", "expected_outcomes[0]")

    obs_buy = ObservationExpectation(
        AssertionKind.JSON_FIELD_EQUALS,
        source_claim=r1_out0,
        json_path="status",
        expected="active",
    )
    obs_cancel = ObservationExpectation(
        AssertionKind.JSON_FIELD_EQUALS,
        source_claim=r2_out0,
        json_path="status",
        expected="cancelled",
    )

    model = StateModel(
        model_id="SM-e2e",
        spec_id="spec-e2e",
        entities=(
            StateEntity("E-prod", "Product", (r1_act,)),
            StateEntity("E-ord", "Order", (r1_act, r2_act)),
        ),
        variables=(
            StateVariable("Product.inventory", "Product", "inventory", StateVarType.INTEGER, (r1_pre,)),
            StateVariable(
                "Order.status",
                "Order",
                "status",
                StateVarType.ENUM,
                (r1_out0, r2_pre),
                allowed_values=("active", "cancelled"),
            ),
            StateVariable("Order.id", "Order", "id", StateVarType.IDENTIFIER, (r1_act,)),
        ),
        transitions=(
            StateTransition(
                transition_id="T-buy",
                name="Purchase",
                entity_name="Order",
                action_claim=r1_act,
                preconditions=(StateCondition("C-inv", "Product.inventory", ComparisonOp.GTE, 1, r1_pre),),
                mutations=(
                    StateMutation("M-dec", "Product.inventory", MutationOp.DECREMENT, r1_out0, operand=1),
                    StateMutation("M-stat", "Order.status", MutationOp.SET, r1_out0, operand="active"),
                ),
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.CREATE, r1_act, id_var_id="Order.id"),
                expected_statuses=(ExpectedStatusSpec(201, r1_out0),),
                expected_observations=(obs_buy,),
            ),
            StateTransition(
                transition_id="T-cancel",
                name="Cancel",
                entity_name="Order",
                action_claim=r2_act,
                preconditions=(StateCondition("C-stat", "Order.status", ComparisonOp.EQ, "active", r2_pre),),
                mutations=(StateMutation("M-can", "Order.status", MutationOp.SET, r2_out0, operand="cancelled"),),
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.DELETE, r2_act),
                expected_observations=(obs_cancel,),
            ),
        ),
    )

    setup_steps = (
        (
            SetupStepBinding(
                setup_step_id="seed-items",
                method="POST",
                path="/seed-items",
                body={"count": 1},
                verification_checks=(
                    ObservationExpectation(
                        AssertionKind.HTTP_STATUS,
                        source_claim=ClaimSourceRef("REQ-001", "setup", ProvenanceKind.EXPLICIT),
                        expected=201,
                    ),
                ),
            ),
        )
        if with_setup_step
        else ()
    )
    setup = InitialStateSetup(
        setup_id="setup-e2e",
        initial_values=(
            InitialValueSpec("Product.inventory", 1, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="seed"),
        ),
        setup_steps=setup_steps,
    )

    bindings = {
        "T-buy": ActionBinding(
            transition_id="T-buy",
            method="POST",
            path_template="/orders",
            body_template={"product_id": 1},
            extract_vars={"order_id": "id"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        ),
        "T-cancel": ActionBinding(
            transition_id="T-cancel",
            method="POST",
            path_template="/orders/{{order_id}}/cancel",
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        ),
    }

    graph = build_dependency_graph(model, spec=spec, initial_setup=setup)
    gen = generate_scenarios(model, graph, spec=spec, initial_setup=setup)
    cross_scenarios = [s for s in gen.scenarios if s.category is ScenarioCategory.CROSS_FEATURE]
    bundle = compile_scenarios(
        cross_scenarios,
        model,
        spec,
        bindings,
        initial_setup=setup,
        setup_authorized=with_setup_step,
    )
    return spec, bundle


class TestStateFlowCompilerE2E(unittest.TestCase):
    """End-to-end verification of compiled StateFlow scenarios via M2 Runner and M4 Oracle."""

    def test_e2e_pass_and_runtime_identifier_propagation(self) -> None:
        spec, bundle = _build_e2e_artifacts(with_setup_step=False)
        self.assertTrue(bundle.is_valid)
        self.assertEqual(len(bundle.sequences), 1)
        assert bundle.combined_oracle_mapping is not None

        seq = next(iter(bundle.sequences.values()))
        with _ControlledOrderRESTServer() as srv:
            trace = run_sequence(srv.base_url, seq, allow_loopback=True)
            self.assertEqual(srv.received_paths, ["/orders", "/orders/ord-42/cancel"])

        self.assertFalse(trace.aborted)
        self.assertEqual(trace.observations[0].extracted_vars, {"order_id": "ord-42"})
        report = evaluate_spec(
            spec,
            bundle.combined_oracle_mapping,
            bundle.sequences,
            {seq.sequence_id: trace},
        )
        self.assertEqual(report.overall_verdict, OracleVerdictKind.PASS)
        self.assertEqual(
            {r.requirement_id: r.implementation_status for r in report.requirement_results},
            {"REQ-001": ImplementationStatus.IMPLEMENTED, "REQ-002": ImplementationStatus.IMPLEMENTED},
        )

    def test_e2e_incorrect_application_behaviour_fails_oracle(self) -> None:
        spec, bundle = _build_e2e_artifacts(with_setup_step=False)
        assert bundle.combined_oracle_mapping is not None
        seq = next(iter(bundle.sequences.values()))

        with _ControlledOrderRESTServer(buggy_cancel=True) as srv:
            trace = run_sequence(srv.base_url, seq, allow_loopback=True)

        report = evaluate_spec(
            spec,
            bundle.combined_oracle_mapping,
            bundle.sequences,
            {seq.sequence_id: trace},
        )
        self.assertEqual(report.overall_verdict, OracleVerdictKind.FAIL)
        by_req = {r.requirement_id: r for r in report.requirement_results}
        self.assertEqual(by_req["REQ-001"].verdict, OracleVerdictKind.PASS)
        self.assertEqual(by_req["REQ-002"].verdict, OracleVerdictKind.FAIL)
        self.assertEqual(by_req["REQ-002"].implementation_status, ImplementationStatus.PARTIALLY_IMPLEMENTED)

    def test_e2e_incomplete_execution_timeout_returns_insufficient_evidence(self) -> None:
        spec, bundle = _build_e2e_artifacts(with_setup_step=False)
        assert bundle.combined_oracle_mapping is not None
        seq = next(iter(bundle.sequences.values()))

        with _ControlledOrderRESTServer(slow_cancel_s=0.4) as srv:
            trace = run_sequence(
                srv.base_url,
                seq,
                limits=RunnerLimits(request_timeout_s=0.1, total_timeout_s=0.3),
                allow_loopback=True,
            )

        self.assertTrue(trace.aborted)
        report = evaluate_spec(
            spec,
            bundle.combined_oracle_mapping,
            bundle.sequences,
            {seq.sequence_id: trace},
        )
        self.assertEqual(report.overall_verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        by_req = {r.requirement_id: r for r in report.requirement_results}
        self.assertEqual(by_req["REQ-002"].verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        self.assertEqual(by_req["REQ-002"].implementation_status, ImplementationStatus.UNVERIFIED)

    def test_e2e_multi_req_with_setup_failure_not_attributed_to_requirements(self) -> None:
        spec, bundle = _build_e2e_artifacts(with_setup_step=True)
        self.assertTrue(bundle.is_valid)
        assert bundle.combined_oracle_mapping is not None
        seq = next(iter(bundle.sequences.values()))
        self.assertTrue(seq.steps[0].step_id.startswith("STEP-SETUP-00-"))

        with _ControlledOrderRESTServer(fail_setup=True) as srv:
            trace = run_sequence(srv.base_url, seq, allow_loopback=True)

        report = evaluate_spec(
            spec,
            bundle.combined_oracle_mapping,
            bundle.sequences,
            {seq.sequence_id: trace},
        )
        # Setup failure must produce INSUFFICIENT_EVIDENCE, never FAIL on downstream requirements
        self.assertEqual(report.overall_verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        for req_res in report.requirement_results:
            self.assertEqual(req_res.verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
            self.assertEqual(req_res.implementation_status, ImplementationStatus.UNVERIFIED)

    def test_e2e_stateless_model_compile_run_oracle_and_origin_header(self) -> None:
        received_origins: list[str | None] = []

        class _StatelessServer:
            def __init__(self, *, wrong_status: bool = False) -> None:
                self._wrong_status = wrong_status

                class _Handler(BaseHTTPRequestHandler):
                    def do_GET(self) -> None:  # noqa: N802
                        origin = self.headers.get("Origin")
                        received_origins.append(origin)
                        if self._outer._wrong_status:
                            code = 500
                        elif origin and "evil.example" in origin:
                            code = 403
                        else:
                            code = 200
                        body = json.dumps({"ok": code == 200}).encode("utf-8")
                        self.send_response(code)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                    def log_message(self, format: str, *args: object) -> None:
                        return

                _Handler._outer = self  # type: ignore[attr-defined]
                self._httpd = HTTPServer(("127.0.0.1", 0), _Handler)
                self.base_url = f"http://127.0.0.1:{self._httpd.server_port}"
                self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

            def __enter__(self) -> "_StatelessServer":
                self._thread.start()
                return self

            def __exit__(self, *_: object) -> None:
                self._httpd.shutdown()
                self._httpd.server_close()
                self._thread.join(timeout=2)

        text = "REQ-001: GET /api/health returns 200.\nREQ-002: Non-loopback Origin header returns 403."
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        s1 = SourceSpan(9, 36, 1, 1, text[9:36])
        s2_start = text.index("Non-loopback")
        s2_end = s2_start + len("Non-loopback Origin header returns 403.")
        s2 = SourceSpan(s2_start, s2_end, 2, 2, text[s2_start:s2_end])
        req1 = AtomicRequirement(
            requirement_id="REQ-001",
            title="Health",
            actor=None,
            preconditions=(),
            action=ProvenancedClaim("GET /api/health", ProvenanceKind.EXPLICIT, SourceSpan(9, 24, 1, 1, text[9:24])),
            expected_outcomes=(ProvenancedClaim("returns 200", ProvenanceKind.EXPLICIT, SourceSpan(25, 36, 1, 1, text[25:36])),),
            constraints=(),
            invariants=(),
            source_span=s1,
            status=RequirementStatus.CLEAR,
        )
        r2_act_start = text.index("Non-loopback")
        r2_act_end = r2_act_start + len("Non-loopback Origin header")
        r2_out_start = text.index("returns 403")
        r2_out_end = r2_out_start + len("returns 403")
        req2 = AtomicRequirement(
            requirement_id="REQ-002",
            title="Origin check",
            actor=None,
            preconditions=(),
            action=ProvenancedClaim("Non-loopback Origin header", ProvenanceKind.EXPLICIT, SourceSpan(r2_act_start, r2_act_end, 2, 2, text[r2_act_start:r2_act_end])),
            expected_outcomes=(ProvenancedClaim("returns 403", ProvenanceKind.EXPLICIT, SourceSpan(r2_out_start, r2_out_end, 2, 2, text[r2_out_start:r2_out_end])),),
            constraints=(),
            invariants=(),
            source_span=s2,
            status=RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-stateless-e2e", digest, digest, (req1, req2))

        model = StateModel(
            model_id="SM-stateless-e2e",
            spec_id=spec.spec_id,
            entities=(),
            variables=(),
            transitions=(
                StateTransition(
                    "T-health",
                    "Health",
                    None,
                    _ref("REQ-001", "action"),
                    expected_statuses=(ExpectedStatusSpec(200, _ref("REQ-001", "expected_outcomes[0]")),),
                ),
                StateTransition(
                    "T-origin",
                    "Origin rejected",
                    None,
                    _ref("REQ-002", "action"),
                    expected_statuses=(ExpectedStatusSpec(403, _ref("REQ-002", "expected_outcomes[0]")),),
                ),
            ),
        )
        bindings = {
            "T-health": ActionBinding(
                transition_id="T-health",
                method="GET",
                path_template="/api/health",
                approval_status=BindingApprovalStatus.APPROVED,
                origin=BindingOrigin.USER_EXPLICIT,
            ),
            "T-origin": ActionBinding(
                transition_id="T-origin",
                method="GET",
                path_template="/api/health",
                headers={"Origin": "https://evil.example"},
                approval_status=BindingApprovalStatus.APPROVED,
                origin=BindingOrigin.USER_EXPLICIT,
            ),
        }

        graph = build_dependency_graph(model, spec=spec)
        gen = generate_scenarios(model, graph, spec=spec)
        self.assertTrue(gen.is_valid)
        self.assertEqual(len(gen.scenarios), 2)
        bundle = compile_scenarios(gen.scenarios, model, spec, bindings)
        self.assertTrue(bundle.is_valid)
        assert bundle.combined_oracle_mapping is not None

        received_origins.clear()
        with _StatelessServer(wrong_status=False) as srv:
            traces = {
                seq_id: run_sequence(srv.base_url, seq, allow_loopback=True)
                for seq_id, seq in bundle.sequences.items()
            }
        report_ok = evaluate_spec(spec, bundle.combined_oracle_mapping, bundle.sequences, traces)
        self.assertEqual(report_ok.overall_verdict, OracleVerdictKind.PASS)
        self.assertIn("https://evil.example", received_origins)

        with _StatelessServer(wrong_status=True) as srv:
            traces_fail = {
                seq_id: run_sequence(srv.base_url, seq, allow_loopback=True)
                for seq_id, seq in bundle.sequences.items()
            }
        report_fail = evaluate_spec(spec, bundle.combined_oracle_mapping, bundle.sequences, traces_fail)
        self.assertEqual(report_fail.overall_verdict, OracleVerdictKind.FAIL)


if __name__ == "__main__":
    unittest.main()
