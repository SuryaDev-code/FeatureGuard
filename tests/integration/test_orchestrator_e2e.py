"""End-to-end integration tests for M6.7 unified orchestration."""

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from featureguard.llm.base import LLMRequest, LLMResponse, ProviderHealthResult
from featureguard.oracle.models import (
    AssertionKind,
    ImplementationStatus,
    OracleVerdictKind,
)
from featureguard.orchestrator import (
    OrchestrationLimits,
    OrchestrationRequest,
    ProviderHealthStatus,
    StageStatus,
    WorkflowStatus,
    run_verification_workflow,
)
from featureguard.stateflow.enrichment import (
    SemanticSupportStatus,
    create_approval_record,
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
from featureguard.stateflow.models import (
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
    SetupStepBinding,
    StateCondition,
    StateEntity,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    StateVarType,
)


def _span(text: str = "excerpt") -> SourceSpan:
    return SourceSpan(0, len(text), 1, 1, text)


def _claim(text: str) -> ProvenancedClaim:
    return ProvenancedClaim(text, ProvenanceKind.EXPLICIT, _span(text))


def _ref(req_id: str, ref: str) -> ClaimSourceRef:
    return ClaimSourceRef(req_id, ref, ProvenanceKind.EXPLICIT)


class _ControlledAppServer:
    """In-process loopback HTTP server for unified orchestration E2E tests."""

    def __init__(
        self,
        *,
        buggy_cancel: bool = False,
        slow_cancel_s: float = 0.0,
        fail_setup: bool = False,
    ) -> None:
        self.received_paths: list[str] = []
        orders: dict[str, dict[str, object]] = {}
        next_num = [100]

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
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

    def __enter__(self) -> "_ControlledAppServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5.0)


def _build_e2e_inputs(*, with_setup_step: bool = False):
    digest = hashlib.sha256(b"orch-e2e").hexdigest()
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
    spec = ExpectedBehaviourSpec("spec-orch-e2e", digest, digest, (req1, req2))

    r1_act = _ref("REQ-001", "action")
    r1_pre = _ref("REQ-001", "preconditions[0]")
    r1_out = _ref("REQ-001", "expected_outcomes[0]")
    r2_act = _ref("REQ-002", "action")
    r2_pre = _ref("REQ-002", "preconditions[0]")
    r2_out = _ref("REQ-002", "expected_outcomes[0]")

    model = StateModel(
        model_id="SM-orch-e2e",
        spec_id="spec-orch-e2e",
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
                (r1_out, r2_pre),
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
                    StateMutation("M-dec", "Product.inventory", MutationOp.DECREMENT, r1_out, operand=1),
                    StateMutation("M-stat", "Order.status", MutationOp.SET, r1_out, operand="active"),
                ),
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.CREATE, r1_act, id_var_id="Order.id"),
                expected_statuses=(ExpectedStatusSpec(201, r1_out),),
                expected_observations=(
                    ObservationExpectation(
                        AssertionKind.JSON_FIELD_EQUALS,
                        source_claim=r1_out,
                        json_path="status",
                        expected="active",
                    ),
                ),
            ),
            StateTransition(
                transition_id="T-cancel",
                name="Cancel",
                entity_name="Order",
                action_claim=r2_act,
                preconditions=(StateCondition("C-stat", "Order.status", ComparisonOp.EQ, "active", r2_pre),),
                mutations=(StateMutation("M-can", "Order.status", MutationOp.SET, r2_out, operand="cancelled"),),
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.DELETE, r2_act),
                expected_observations=(
                    ObservationExpectation(
                        AssertionKind.JSON_FIELD_EQUALS,
                        source_claim=r2_out,
                        json_path="status",
                        expected="cancelled",
                    ),
                ),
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
        setup_id="setup-orch-e2e",
        initial_values=(
            InitialValueSpec("Product.inventory", 1, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="seed"),
        ),
        setup_steps=setup_steps,
    )
    bindings = {
        "T-buy": ActionBinding(
            "T-buy",
            "POST",
            "/orders",
            body_template={"product_id": 1},
            extract_vars={"order_id": "id"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        ),
        "T-cancel": ActionBinding(
            "T-cancel",
            "POST",
            "/orders/{{order_id}}/cancel",
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        ),
    }
    return spec, model, setup, bindings


class TestOrchestratorE2E(unittest.TestCase):
    """End-to-end integration tests for run_verification_workflow."""

    def test_e2e_pass_and_runtime_id_propagation_with_m5_failure_isolation(self) -> None:
        spec, model, setup, bindings = _build_e2e_inputs()
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_root = Path(tmpdir) / "missing-candidate"
            with _ControlledAppServer() as srv:
                res = run_verification_workflow(
                    OrchestrationRequest(
                        spec=spec,
                        state_model=model,
                        initial_setup=setup,
                        action_bindings=bindings,
                        target_base_url=srv.base_url,
                        candidate_root_path=missing_root,
                    )
                )

        self.assertEqual(res.status, WorkflowStatus.COMPLETED)
        code_stage = next(s for s in res.stage_summaries if s.stage == "code_intel")
        self.assertEqual(code_stage.status, StageStatus.FAILED)
        assert res.verification_report is not None
        self.assertEqual(res.verification_report.overall_verdict, OracleVerdictKind.PASS)

    def test_e2e_ai_enrichment_approval_and_oracle_execution(self) -> None:
        from dataclasses import replace as dc_replace

        spec, _, setup, bindings = _build_e2e_inputs()
        enr_payload = {
            "entities": [
                {
                    "entity_id": "E-prod",
                    "name": "Product",
                    "source_claims": [
                        {"requirement_id": "REQ-001", "claim_ref": "action", "provenance": "explicit"}
                    ],
                },
                {
                    "entity_id": "E-ord",
                    "name": "Order",
                    "source_claims": [
                        {"requirement_id": "REQ-001", "claim_ref": "action", "provenance": "explicit"}
                    ],
                },
            ],
            "variables": [
                {
                    "var_id": "Product.inventory",
                    "entity_name": "Product",
                    "name": "inventory",
                    "var_type": "integer",
                    "source_claims": [
                        {"requirement_id": "REQ-001", "claim_ref": "preconditions[0]", "provenance": "explicit"}
                    ],
                },
                {
                    "var_id": "Order.status",
                    "entity_name": "Order",
                    "name": "status",
                    "var_type": "enum",
                    "allowed_values": ["active", "cancelled"],
                    "source_claims": [
                        {"requirement_id": "REQ-001", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"}
                    ],
                },
                {
                    "var_id": "Order.id",
                    "entity_name": "Order",
                    "name": "id",
                    "var_type": "identifier",
                    "source_claims": [
                        {"requirement_id": "REQ-001", "claim_ref": "action", "provenance": "explicit"}
                    ],
                },
            ],
            "transitions": [
                {
                    "transition_id": "T-buy",
                    "name": "Purchase",
                    "entity_name": "Order",
                    "action_claim": {"requirement_id": "REQ-001", "claim_ref": "action", "provenance": "explicit"},
                    "preconditions": [
                        {
                            "condition_id": "C-inv",
                            "var_id": "Product.inventory",
                            "operator": "gte",
                            "expected_value": 1,
                            "source_claim": {"requirement_id": "REQ-001", "claim_ref": "preconditions[0]", "provenance": "explicit"},
                        }
                    ],
                    "mutations": [
                        {
                            "mutation_id": "M-dec",
                            "var_id": "Product.inventory",
                            "operation": "decrement",
                            "operand": 1,
                            "source_claim": {"requirement_id": "REQ-001", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        },
                        {
                            "mutation_id": "M-stat",
                            "var_id": "Order.status",
                            "operation": "set",
                            "operand": "active",
                            "source_claim": {"requirement_id": "REQ-001", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        },
                    ],
                    "lifecycle_effect": {
                        "entity_name": "Order",
                        "operation": "create",
                        "id_var_id": "Order.id",
                        "source_claim": {"requirement_id": "REQ-001", "claim_ref": "action", "provenance": "explicit"},
                    },
                    "expected_statuses": [
                        {
                            "status_code": 201,
                            "source_claim": {"requirement_id": "REQ-001", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        }
                    ],
                    "expected_observations": [
                        {
                            "kind": "json_field_equals",
                            "json_path": "status",
                            "expected": "active",
                            "source_claim": {"requirement_id": "REQ-001", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        }
                    ],
                },
                {
                    "transition_id": "T-cancel",
                    "name": "Cancel",
                    "entity_name": "Order",
                    "action_claim": {"requirement_id": "REQ-002", "claim_ref": "action", "provenance": "explicit"},
                    "preconditions": [
                        {
                            "condition_id": "C-stat",
                            "var_id": "Order.status",
                            "operator": "eq",
                            "expected_value": "active",
                            "source_claim": {"requirement_id": "REQ-002", "claim_ref": "preconditions[0]", "provenance": "explicit"},
                        }
                    ],
                    "mutations": [
                        {
                            "mutation_id": "M-can",
                            "var_id": "Order.status",
                            "operation": "set",
                            "operand": "cancelled",
                            "source_claim": {"requirement_id": "REQ-002", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        }
                    ],
                    "expected_observations": [
                        {
                            "kind": "json_field_equals",
                            "json_path": "status",
                            "expected": "cancelled",
                            "source_claim": {"requirement_id": "REQ-002", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        }
                    ],
                },
            ],
        }

        class _FakeEnrichProvider:
            def __init__(self) -> None:
                self.health_calls = 0

            def check_health(self) -> ProviderHealthResult:
                self.health_calls += 1
                return ProviderHealthResult("ollama", "fake-local", True, True, "ok")

            def generate(self, request: LLMRequest) -> LLMResponse:
                return LLMResponse(
                    raw_text=json.dumps(enr_payload),
                    provider="fake",
                    model="fake-local",
                    latency_ms=1.0,
                )

        # Step 1: Propose via orchestrator (with SupportsHealthCheck)
        enrich_provider = _FakeEnrichProvider()
        res_prop = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                enable_model_enrichment=True,
                enrichment_provider=enrich_provider,
            )
        )
        self.assertEqual(res_prop.status, WorkflowStatus.AWAITING_MODEL_REVIEW)
        self.assertEqual(enrich_provider.health_calls, 1)
        self.assertEqual(len(res_prop.provider_health_summaries), 1)
        self.assertEqual(res_prop.provider_health_summaries[0].status, ProviderHealthStatus.HEALTHY)
        assert res_prop.enrichment_result is not None
        cand = res_prop.enrichment_result

        # Step 2: Human review & explicit approval
        confirmed = tuple(
            dc_replace(a, semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED)
            for a in cand.element_assessments
        )
        reviewed_cand = dc_replace(cand, element_assessments=confirmed)
        approval = create_approval_record(
            cand, spec, approved=True, reviewer_id="alice", reviewed_assessments=confirmed
        )

        # Step 3: Approved execution against controlled HTTP server -> M4 PASS
        with _ControlledAppServer() as srv:
            res_done = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    enrichment_candidate=reviewed_cand,
                    model_approval_record=approval,
                    initial_setup=setup,
                    action_bindings=bindings,
                    target_base_url=srv.base_url,
                )
            )
        self.assertEqual(res_done.status, WorkflowStatus.COMPLETED)
        self.assertIs(res_done.model_approval_verified, True)
        assert res_done.verification_report is not None
        self.assertEqual(res_done.verification_report.overall_verdict, OracleVerdictKind.PASS)
        self.assertEqual(
            {r.requirement_id: r.implementation_status for r in res_done.verification_report.requirement_results},
            {"REQ-001": ImplementationStatus.IMPLEMENTED, "REQ-002": ImplementationStatus.IMPLEMENTED},
        )

    def test_e2e_incorrect_behaviour_fails_oracle(self) -> None:
        spec, model, setup, bindings = _build_e2e_inputs()
        with _ControlledAppServer(buggy_cancel=True) as srv:
            res = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    state_model=model,
                    initial_setup=setup,
                    action_bindings=bindings,
                    target_base_url=srv.base_url,
                )
            )
        self.assertEqual(res.status, WorkflowStatus.COMPLETED)
        assert res.verification_report is not None
        self.assertEqual(res.verification_report.overall_verdict, OracleVerdictKind.FAIL)

    def test_e2e_timeout_returns_insufficient_evidence(self) -> None:
        spec, model, setup, bindings = _build_e2e_inputs()
        with _ControlledAppServer(slow_cancel_s=0.4) as srv:
            res = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    state_model=model,
                    initial_setup=setup,
                    action_bindings=bindings,
                    target_base_url=srv.base_url,
                    limits=OrchestrationLimits(
                        runner=RunnerLimits(request_timeout_s=0.1, total_timeout_s=0.3)
                    ),
                )
            )
        self.assertEqual(res.status, WorkflowStatus.COMPLETED)
        assert res.execution_summary is not None
        self.assertTrue(res.execution_summary.aborted_sequence_ids)
        assert res.verification_report is not None
        self.assertEqual(
            res.verification_report.overall_verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE
        )

    def test_e2e_setup_failure_and_mixed_bundle_strict_block(self) -> None:
        spec, model, setup, bindings = _build_e2e_inputs(with_setup_step=True)
        with _ControlledAppServer(fail_setup=True) as srv:
            res_setup_fail = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    state_model=model,
                    initial_setup=setup,
                    action_bindings=bindings,
                    setup_authorized=True,
                    target_base_url=srv.base_url,
                )
            )
        self.assertEqual(res_setup_fail.status, WorkflowStatus.COMPLETED)
        assert res_setup_fail.verification_report is not None
        self.assertEqual(
            res_setup_fail.verification_report.overall_verdict,
            OracleVerdictKind.INSUFFICIENT_EVIDENCE,
        )

        # Mixed READY (T-buy) and PENDING (T-cancel) must not execute partial bundle
        pending_bindings = dict(bindings)
        pending_bindings["T-cancel"] = ActionBinding(
            "T-cancel",
            "POST",
            "/orders/{{order_id}}/cancel",
            approval_status=BindingApprovalStatus.PENDING_APPROVAL,
        )
        with _ControlledAppServer() as srv:
            res_mixed = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    state_model=model,
                    initial_setup=setup,
                    action_bindings=pending_bindings,
                    setup_authorized=True,
                    target_base_url=srv.base_url,
                )
            )
            self.assertEqual(srv.received_paths, [])
        self.assertEqual(res_mixed.status, WorkflowStatus.AWAITING_BINDING_APPROVAL)
        self.assertIsNone(res_mixed.execution_summary)
        self.assertIsNone(res_mixed.verification_report)

    def test_e2e_m5_valid_codebase_advisory_truncation_isolation(self) -> None:
        from featureguard.code_intel.config import ScannerLimits

        spec, model, setup, bindings = _build_e2e_inputs()
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "a.py").write_text("def create_order():\n    return {'id': '1'}\n", encoding="utf-8")
            (root / "b.py").write_text("def cancel_order():\n    return {'status': 'cancelled'}\n", encoding="utf-8")
            with _ControlledAppServer() as srv:
                res = run_verification_workflow(
                    OrchestrationRequest(
                        spec=spec,
                        state_model=model,
                        initial_setup=setup,
                        action_bindings=bindings,
                        target_base_url=srv.base_url,
                        candidate_root_path=root,
                        limits=OrchestrationLimits(scanner=ScannerLimits(max_files=1)),
                    )
                )
        self.assertEqual(res.status, WorkflowStatus.COMPLETED)
        assert res.code_intel_summary is not None
        self.assertTrue(res.code_intel_summary.truncated)
        self.assertEqual(res.code_intel_summary.file_count, 1)
        assert res.verification_report is not None
        self.assertEqual(res.verification_report.overall_verdict, OracleVerdictKind.PASS)

    def test_e2e_ai_enrichment_approval_and_oracle_execution_with_enrichment_provider(self) -> None:
        from dataclasses import replace as dc_replace

        spec, _, setup, bindings = _build_e2e_inputs()
        enr_payload = {
            "entities": [
                {
                    "entity_id": "E-prod",
                    "name": "Product",
                    "source_claims": [
                        {"requirement_id": "REQ-001", "claim_ref": "action", "provenance": "explicit"}
                    ],
                },
                {
                    "entity_id": "E-ord",
                    "name": "Order",
                    "source_claims": [
                        {"requirement_id": "REQ-001", "claim_ref": "action", "provenance": "explicit"}
                    ],
                },
            ],
            "variables": [
                {
                    "var_id": "Product.inventory",
                    "entity_name": "Product",
                    "name": "inventory",
                    "var_type": "integer",
                    "source_claims": [
                        {"requirement_id": "REQ-001", "claim_ref": "preconditions[0]", "provenance": "explicit"}
                    ],
                },
                {
                    "var_id": "Order.status",
                    "entity_name": "Order",
                    "name": "status",
                    "var_type": "enum",
                    "allowed_values": ["active", "cancelled"],
                    "source_claims": [
                        {"requirement_id": "REQ-001", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"}
                    ],
                },
                {
                    "var_id": "Order.id",
                    "entity_name": "Order",
                    "name": "id",
                    "var_type": "identifier",
                    "source_claims": [
                        {"requirement_id": "REQ-001", "claim_ref": "action", "provenance": "explicit"}
                    ],
                },
            ],
            "transitions": [
                {
                    "transition_id": "T-buy",
                    "name": "Purchase",
                    "entity_name": "Order",
                    "action_claim": {"requirement_id": "REQ-001", "claim_ref": "action", "provenance": "explicit"},
                    "preconditions": [
                        {
                            "condition_id": "C-inv",
                            "var_id": "Product.inventory",
                            "operator": "gte",
                            "expected_value": 1,
                            "source_claim": {"requirement_id": "REQ-001", "claim_ref": "preconditions[0]", "provenance": "explicit"},
                        }
                    ],
                    "mutations": [
                        {
                            "mutation_id": "M-dec",
                            "var_id": "Product.inventory",
                            "operation": "decrement",
                            "operand": 1,
                            "source_claim": {"requirement_id": "REQ-001", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        },
                        {
                            "mutation_id": "M-stat",
                            "var_id": "Order.status",
                            "operation": "set",
                            "operand": "active",
                            "source_claim": {"requirement_id": "REQ-001", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        },
                    ],
                    "lifecycle_effect": {
                        "entity_name": "Order",
                        "operation": "create",
                        "id_var_id": "Order.id",
                        "source_claim": {"requirement_id": "REQ-001", "claim_ref": "action", "provenance": "explicit"},
                    },
                    "expected_statuses": [
                        {
                            "status_code": 201,
                            "source_claim": {"requirement_id": "REQ-001", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        }
                    ],
                    "expected_observations": [
                        {
                            "kind": "json_field_equals",
                            "json_path": "status",
                            "expected": "active",
                            "source_claim": {"requirement_id": "REQ-001", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        }
                    ],
                },
                {
                    "transition_id": "T-cancel",
                    "name": "Cancel",
                    "entity_name": "Order",
                    "action_claim": {"requirement_id": "REQ-002", "claim_ref": "action", "provenance": "explicit"},
                    "preconditions": [
                        {
                            "condition_id": "C-stat",
                            "var_id": "Order.status",
                            "operator": "eq",
                            "expected_value": "active",
                            "source_claim": {"requirement_id": "REQ-002", "claim_ref": "preconditions[0]", "provenance": "explicit"},
                        }
                    ],
                    "mutations": [
                        {
                            "mutation_id": "M-can",
                            "var_id": "Order.status",
                            "operation": "set",
                            "operand": "cancelled",
                            "source_claim": {"requirement_id": "REQ-002", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        }
                    ],
                    "expected_observations": [
                        {
                            "kind": "json_field_equals",
                            "json_path": "status",
                            "expected": "cancelled",
                            "source_claim": {"requirement_id": "REQ-002", "claim_ref": "expected_outcomes[0]", "provenance": "explicit"},
                        }
                    ],
                },
            ],
        }

        class _FakeEnrichProvider:
            def __init__(self) -> None:
                self.health_calls = 0

            def check_health(self) -> ProviderHealthResult:
                self.health_calls += 1
                return ProviderHealthResult("ollama", "fake-local", True, True, "ok")

            def generate(self, request: LLMRequest) -> LLMResponse:
                return LLMResponse(
                    raw_text=json.dumps(enr_payload),
                    provider="fake",
                    model="fake-local",
                    latency_ms=1.0,
                )

        # Step 1: Propose via orchestrator (with SupportsHealthCheck)
        enrich_provider = _FakeEnrichProvider()
        res_prop = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                enable_model_enrichment=True,
                enrichment_provider=enrich_provider,
            )
        )
        self.assertEqual(res_prop.status, WorkflowStatus.AWAITING_MODEL_REVIEW)
        self.assertEqual(enrich_provider.health_calls, 1)
        self.assertEqual(len(res_prop.provider_health_summaries), 1)
        self.assertEqual(res_prop.provider_health_summaries[0].status, ProviderHealthStatus.HEALTHY)
        assert res_prop.enrichment_result is not None
        cand = res_prop.enrichment_result

        # Step 2: Human review & explicit approval
        confirmed = tuple(
            dc_replace(a, semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED)
            for a in cand.element_assessments
        )
        reviewed_cand = dc_replace(cand, element_assessments=confirmed)
        approval = create_approval_record(
            cand, spec, approved=True, reviewer_id="alice", reviewed_assessments=confirmed
        )

        # Step 3: Approved execution against controlled HTTP server -> M4 PASS
        with _ControlledAppServer() as srv:
            res_done = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    enrichment_candidate=reviewed_cand,
                    model_approval_record=approval,
                    initial_setup=setup,
                    action_bindings=bindings,
                    target_base_url=srv.base_url,
                )
            )
        self.assertEqual(res_done.status, WorkflowStatus.COMPLETED)
        self.assertIs(res_done.model_approval_verified, True)
        assert res_done.verification_report is not None
        self.assertEqual(res_done.verification_report.overall_verdict, OracleVerdictKind.PASS)


if __name__ == "__main__":
    unittest.main()
