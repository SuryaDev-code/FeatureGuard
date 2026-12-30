"""End-to-end tests for M7.5A complete AI-assisted verification workflow."""

from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import threading
import time
import unittest

from featureguard.llm import (
    DEFAULT_OLLAMA_BASE_URL,
    LLMConfig,
    LLMConnectionError,
    LLMRequest,
    LLMResponse,
    OllamaProvider,
    ProviderHealthResult,
)
from featureguard.oracle.models import (
    AssertionKind,
    ImplementationStatus,
    OracleVerdictKind,
)
from featureguard.orchestrator import (
    OrchestrationLimits,
    OrchestrationRequest,
    ProviderHealthStatus,
    WorkflowStatus,
    run_verification_workflow,
)
from featureguard.requirements.models import ProvenanceKind
from featureguard.runner.config import RunnerLimits
from featureguard.stateflow.enrichment import (
    CandidateLifecycleState,
    SemanticSupportStatus,
    create_approval_record,
    modify_candidate_model,
)
from featureguard.stateflow.models import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    InitialStateSetup,
    InitialValueSourceKind,
    InitialValueSpec,
    ObservationExpectation,
    SetupStepBinding,
    StateModel,
)


_REQUIREMENTS_TEXT = (
    "A customer can purchase a product when product inventory >= 1, creating an active order.\n"
    "A customer can cancel an active order so its status becomes cancelled.\n"
    "Product inventory must never be negative.\n"
)


class _ControlledAppServer:
    """In-process loopback HTTP server for M7.5A E2E verification."""

    def __init__(
        self,
        *,
        buggy_cancel: bool = False,
        slow_cancel_s: float = 0.0,
    ) -> None:
        orders: dict[str, dict[str, object]] = {}
        next_num = [1]

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                _ = json.loads(raw.decode("utf-8")) if raw else {}

                if self.path == "/seed-items":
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


class _DeterministicMockAIProvider:
    """Deterministic fake LLMProvider + SupportsHealthCheck for M3 + StateFlow E2E."""

    def __init__(
        self,
        *,
        mode: str = "valid",
        ambiguous: bool = False,
        include_inferred: bool = False,
    ) -> None:
        self.mode = mode
        self.ambiguous = ambiguous
        self.include_inferred = include_inferred
        self.health_calls = 0
        self.generate_calls = 0

    def check_health(self) -> ProviderHealthResult:
        self.health_calls += 1
        return ProviderHealthResult(
            provider="ollama",
            model="qwen2.5-coder:7b",
            server_reachable=True,
            model_available=True,
            detail="mock healthy",
        )

    def generate(self, request: LLMRequest) -> LLMResponse:
        self.generate_calls += 1
        is_req_extract = "Requirement Intelligence" in request.system_prompt
        if is_req_extract:
            if self.mode == "fail_req":
                raise LLMConnectionError("mock M3 connection failure SECRET_CRED")
            if self.mode == "invalid_req_json":
                return LLMResponse("{bad json SECRET_PROMPT", "ollama", "qwen2.5-coder:7b", 1.0)
            return LLMResponse(
                json.dumps(self._req_payload()),
                "ollama",
                "qwen2.5-coder:7b",
                1.0,
            )

        if self.mode == "fail_enrichment":
            raise LLMConnectionError("mock enrichment failure SECRET_CRED")
        if self.mode == "malformed_enrichment":
            return LLMResponse("not json SECRET_RAW", "ollama", "qwen2.5-coder:7b", 1.0)
        if self.mode == "invalid_enrichment_model":
            bad = self._enrichment_payload()
            bad["entities"][0]["source_claims"][0]["requirement_id"] = "REQ-999"
            return LLMResponse(json.dumps(bad), "ollama", "qwen2.5-coder:7b", 1.0)
        return LLMResponse(
            json.dumps(self._enrichment_payload()),
            "ollama",
            "qwen2.5-coder:7b",
            1.0,
        )

    def _req_payload(self) -> dict[str, object]:
        req1 = {
            "title": "Purchase product",
            "excerpt": "A customer can purchase a product when product inventory >= 1, creating an active order.",
            "actor": {"text": "A customer", "provenance": "explicit", "excerpt": "A customer can purchase"},
            "preconditions": [
                {"text": "product inventory >= 1", "provenance": "explicit", "excerpt": "product inventory >= 1"}
            ],
            "action": {"text": "purchase a product", "provenance": "explicit", "excerpt": "purchase a product"},
            "expected_outcomes": [
                {"text": "creating an active order", "provenance": "explicit", "excerpt": "creating an active order"}
            ],
            "constraints": (
                [{"text": "order should reserve stock", "provenance": "inferred"}]
                if self.include_inferred
                else []
            ),
            "invariants": [],
            "status": "needs_clarification" if self.ambiguous else "clear",
            "ambiguities": (
                [{"code": "AMB-1", "message": "Unclear currency", "question_for_user": "Which currency?"}]
                if self.ambiguous
                else []
            ),
        }
        req2 = {
            "title": "Cancel order",
            "excerpt": "A customer can cancel an active order so its status becomes cancelled.",
            "actor": {"text": "A customer", "provenance": "explicit", "excerpt": "A customer can cancel"},
            "preconditions": [
                {"text": "an active order", "provenance": "explicit", "excerpt": "an active order so"}
            ],
            "action": {"text": "cancel an active order", "provenance": "explicit", "excerpt": "cancel an active order"},
            "expected_outcomes": [
                {"text": "status becomes cancelled", "provenance": "explicit", "excerpt": "status becomes cancelled"}
            ],
            "constraints": [],
            "invariants": [],
            "status": "clear",
            "ambiguities": [],
        }
        return {
            "requirements": [req1, req2],
            "global_invariants": [
                {
                    "description": "Product inventory must never be negative.",
                    "provenance": "explicit",
                    "evaluability": "human_readable_only",
                    "structured_condition": None,
                    "excerpt": "Product inventory must never be negative.",
                }
            ],
        }

    def _enrichment_payload(self) -> dict[str, object]:
        return {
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
            "invariants": [
                {
                    "invariant_id": "INV-NONNEG",
                    "description": "Product inventory must never be negative.",
                    "source_claim": {"requirement_id": "GLOBAL", "claim_ref": "global_invariants[0]", "provenance": "explicit"},
                    "condition": {
                        "condition_id": "C-INV",
                        "var_id": "Product.inventory",
                        "operator": "gte",
                        "expected_value": 0,
                        "source_claim": {"requirement_id": "GLOBAL", "claim_ref": "global_invariants[0]", "provenance": "explicit"},
                    },
                }
            ],
            "gaps": [],
        }


def _setup_and_bindings() -> tuple[InitialStateSetup, dict[str, ActionBinding]]:
    setup = InitialStateSetup(
        setup_id="setup-m75a",
        initial_values=(
            InitialValueSpec("Product.inventory", 1, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="seed"),
        ),
        setup_steps=(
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
        ),
    )
    bindings = {
        "T-buy": ActionBinding(
            "T-buy",
            "POST",
            "/orders",
            headers={"Authorization": "Bearer TOP_SECRET_BEARER_TOKEN"},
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
    return setup, bindings


class TestAIWorkflowE2E(unittest.TestCase):
    """Deterministic E2E tests for M7.5A complete AI-assisted verification workflow."""

    def test_complete_five_phase_ai_workflow_pass_fail_insufficient_evidence(self) -> None:
        provider = _DeterministicMockAIProvider()
        # Phase 1 + Phase 2: Natural-language requirements -> M3 -> StateFlow enrichment -> AWAITING_MODEL_REVIEW
        res_prop = run_verification_workflow(
            OrchestrationRequest(
                requirements_text=_REQUIREMENTS_TEXT,
                llm_provider=provider,
                enable_model_enrichment=True,
                spec_id="SPEC-M75A",
            )
        )
        self.assertEqual(res_prop.status, WorkflowStatus.AWAITING_MODEL_REVIEW)
        self.assertEqual(provider.health_calls, 1)
        self.assertEqual(
            [s.operation for s in res_prop.provider_health_summaries],
            ["requirements", "stateflow_enrichment"],
        )
        assert res_prop.spec is not None
        assert res_prop.enrichment_result is not None
        spec = res_prop.spec
        cand = res_prop.enrichment_result
        assert cand.model is not None

        # Phase 3a: Human review inspection + rejection + modification invalidation
        rejected_res = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                enrichment_candidate=replace(cand, lifecycle_state=CandidateLifecycleState.REJECTED),
            )
        )
        self.assertEqual(rejected_res.status, WorkflowStatus.INVALID_MODEL_APPROVAL)

        confirmed = tuple(
            replace(a, semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED)
            for a in cand.element_assessments
        )
        reviewed_cand = replace(cand, element_assessments=confirmed)
        approval = create_approval_record(
            cand, spec, approved=True, reviewer_id="reviewer-1", reviewed_assessments=confirmed
        )

        # Modifying candidate invalidates prior approval
        modified_model = StateModel(
            model_id=cand.model.model_id,
            spec_id=cand.model.spec_id,
            entities=cand.model.entities,
            variables=cand.model.variables,
            transitions=cand.model.transitions,
            invariants=cand.model.invariants,
            dependencies=cand.model.dependencies,
            unresolved_gaps=cand.model.unresolved_gaps + ("Reviewer edit",),
        )
        mod_cand = modify_candidate_model(reviewed_cand, modified_model, spec)
        self.assertEqual(
            run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    enrichment_candidate=mod_cand,
                    model_approval_record=approval,
                )
            ).status,
            WorkflowStatus.STALE_MODEL_APPROVAL,
        )

        setup, bindings = _setup_and_bindings()

        # Phase 4 + 5a: Correct candidate app -> PASS
        with _ControlledAppServer() as srv:
            res_pass = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    enrichment_candidate=reviewed_cand,
                    model_approval_record=approval,
                    initial_setup=setup,
                    action_bindings=bindings,
                    setup_authorized=True,
                    target_base_url=srv.base_url,
                )
            )
        self.assertEqual(res_pass.status, WorkflowStatus.COMPLETED)
        self.assertIs(res_pass.model_approval_verified, True)
        assert res_pass.verification_report is not None
        # M26: overall is PASS only when every requirement and global invariant is PASS.
        self.assertEqual(res_pass.verification_report.overall_verdict, OracleVerdictKind.NOT_EVALUABLE)
        self.assertEqual(
            {r.requirement_id: r.implementation_status for r in res_pass.verification_report.requirement_results},
            {"REQ-001": ImplementationStatus.IMPLEMENTED, "REQ-002": ImplementationStatus.IMPLEMENTED},
        )
        self.assertNotIn("TOP_SECRET_BEARER_TOKEN", repr(res_pass))

        # Phase 4 + 5b: Deliberately incorrect candidate app -> FAIL
        with _ControlledAppServer(buggy_cancel=True) as srv:
            res_fail = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    enrichment_candidate=reviewed_cand,
                    model_approval_record=approval,
                    initial_setup=setup,
                    action_bindings=bindings,
                    setup_authorized=True,
                    target_base_url=srv.base_url,
                )
            )
        self.assertEqual(res_fail.status, WorkflowStatus.COMPLETED)
        assert res_fail.verification_report is not None
        self.assertEqual(res_fail.verification_report.overall_verdict, OracleVerdictKind.FAIL)

        # Phase 4 + 5c: Runtime timeout -> INSUFFICIENT_EVIDENCE
        with _ControlledAppServer(slow_cancel_s=0.4) as srv:
            res_insuff = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    enrichment_candidate=reviewed_cand,
                    model_approval_record=approval,
                    initial_setup=setup,
                    action_bindings=bindings,
                    setup_authorized=True,
                    target_base_url=srv.base_url,
                    limits=OrchestrationLimits(
                        runner=RunnerLimits(request_timeout_s=0.1, total_timeout_s=0.3)
                    ),
                )
            )
        self.assertEqual(res_insuff.status, WorkflowStatus.COMPLETED)
        assert res_insuff.execution_summary is not None
        self.assertTrue(res_insuff.execution_summary.aborted_sequence_ids)
        assert res_insuff.verification_report is not None
        self.assertEqual(
            res_insuff.verification_report.overall_verdict,
            OracleVerdictKind.INSUFFICIENT_EVIDENCE,
        )

    def test_human_approval_boundary_and_independent_gates(self) -> None:
        provider = _DeterministicMockAIProvider(include_inferred=True)
        res_prop = run_verification_workflow(
            OrchestrationRequest(
                requirements_text=_REQUIREMENTS_TEXT,
                llm_provider=provider,
                enable_model_enrichment=True,
                spec_id="SPEC-BOUNDARY",
            )
        )
        assert res_prop.spec is not None and res_prop.enrichment_result is not None
        spec = res_prop.spec
        cand = res_prop.enrichment_result
        # INFERRED provenance preserved in M3 spec even after approval
        self.assertEqual(spec.requirements[0].constraints[0].provenance, ProvenanceKind.INFERRED)

        # Missing approval -> AWAITING_MODEL_APPROVAL
        self.assertEqual(
            run_verification_workflow(OrchestrationRequest(spec=spec, enrichment_candidate=cand)).status,
            WorkflowStatus.AWAITING_MODEL_APPROVAL,
        )

        confirmed = tuple(
            replace(a, semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED)
            for a in cand.element_assessments
        )
        reviewed_cand = replace(cand, element_assessments=confirmed)
        approval = create_approval_record(
            cand, spec, approved=True, reviewer_id="alice", reviewed_assessments=confirmed
        )
        # Approval never promotes INFERRED provenance to EXPLICIT
        self.assertEqual(spec.requirements[0].constraints[0].provenance, ProvenanceKind.INFERRED)

        # Invalid & stale approval blocked
        self.assertEqual(
            run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    enrichment_candidate=reviewed_cand,
                    model_approval_record=replace(approval, approval_fingerprint="0" * 64),
                )
            ).status,
            WorkflowStatus.INVALID_MODEL_APPROVAL,
        )
        self.assertEqual(
            run_verification_workflow(
                OrchestrationRequest(
                    spec=replace(spec, spec_id="SPEC-OTHER"),
                    enrichment_candidate=reviewed_cand,
                    model_approval_record=approval,
                )
            ).status,
            WorkflowStatus.STALE_MODEL_APPROVAL,
        )

        # Valid approval does NOT approve ActionBindings or authorize setup
        setup, bindings = _setup_and_bindings()
        pending_bindings = dict(bindings)
        pending_bindings["T-cancel"] = replace(
            bindings["T-cancel"], approval_status=BindingApprovalStatus.PENDING_APPROVAL
        )
        self.assertEqual(
            run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    enrichment_candidate=reviewed_cand,
                    model_approval_record=approval,
                    initial_setup=setup,
                    action_bindings=pending_bindings,
                    setup_authorized=True,
                )
            ).status,
            WorkflowStatus.AWAITING_BINDING_APPROVAL,
        )
        self.assertEqual(
            run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    enrichment_candidate=reviewed_cand,
                    model_approval_record=approval,
                    initial_setup=setup,
                    action_bindings=bindings,
                    setup_authorized=False,
                )
            ).status,
            WorkflowStatus.AWAITING_SETUP_AUTHORIZATION,
        )

    def test_failure_paths_and_secret_safe_observability(self) -> None:
        # 1. M3 provider failure & invalid M3 JSON
        for mode in ("fail_req", "invalid_req_json"):
            res = run_verification_workflow(
                OrchestrationRequest(
                    requirements_text=_REQUIREMENTS_TEXT,
                    llm_provider=_DeterministicMockAIProvider(mode=mode),
                    enable_model_enrichment=True,
                )
            )
            self.assertEqual(res.status, WorkflowStatus.FAILED)
            self.assertNotIn("SECRET_CRED", repr(res))
            self.assertNotIn("SECRET_PROMPT", repr(res))

        # 2. Ambiguous requirements with clarification gate
        res_amb = run_verification_workflow(
            OrchestrationRequest(
                requirements_text=_REQUIREMENTS_TEXT,
                llm_provider=_DeterministicMockAIProvider(ambiguous=True),
                require_clarifications_resolved=True,
                enable_model_enrichment=True,
            )
        )
        self.assertEqual(res_amb.status, WorkflowStatus.AWAITING_CLARIFICATION)

        # 3. StateFlow provider failure, malformed enrichment, and StateModel validation failure
        for mode in ("fail_enrichment", "malformed_enrichment", "invalid_enrichment_model"):
            res = run_verification_workflow(
                OrchestrationRequest(
                    requirements_text=_REQUIREMENTS_TEXT,
                    llm_provider=_DeterministicMockAIProvider(mode=mode),
                    enable_model_enrichment=True,
                )
            )
            self.assertEqual(res.status, WorkflowStatus.ENRICHMENT_FAILED)
            self.assertNotIn("SECRET_CRED", repr(res))
            self.assertNotIn("SECRET_RAW", repr(res))

        # 4. Target application unavailable (closed loopback port)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]

        res_prop = run_verification_workflow(
            OrchestrationRequest(
                requirements_text=_REQUIREMENTS_TEXT,
                llm_provider=_DeterministicMockAIProvider(),
                enable_model_enrichment=True,
            )
        )
        assert res_prop.spec is not None and res_prop.enrichment_result is not None
        confirmed = tuple(
            replace(a, semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED)
            for a in res_prop.enrichment_result.element_assessments
        )
        reviewed = replace(res_prop.enrichment_result, element_assessments=confirmed)
        approval = create_approval_record(
            res_prop.enrichment_result,
            res_prop.spec,
            approved=True,
            reviewer_id="alice",
            reviewed_assessments=confirmed,
        )
        setup, bindings = _setup_and_bindings()
        res_unreach = run_verification_workflow(
            OrchestrationRequest(
                spec=res_prop.spec,
                enrichment_candidate=reviewed,
                model_approval_record=approval,
                initial_setup=setup,
                action_bindings=bindings,
                setup_authorized=True,
                target_base_url=f"http://127.0.0.1:{unused_port}",
            )
        )
        self.assertEqual(res_unreach.status, WorkflowStatus.COMPLETED)
        assert res_unreach.execution_summary is not None
        self.assertTrue(res_unreach.execution_summary.aborted_sequence_ids)
        assert res_unreach.verification_report is not None
        self.assertEqual(
            res_unreach.verification_report.overall_verdict,
            OracleVerdictKind.INSUFFICIENT_EVIDENCE,
        )


@unittest.skipUnless(
    os.environ.get("FEATUREGUARD_RUN_LIVE_OLLAMA") == "1",
    "Opt-in live Ollama E2E test (set FEATUREGUARD_RUN_LIVE_OLLAMA=1 to enable).",
)
class TestLiveOllamaAIWorkflow(unittest.TestCase):
    """Optional live local Ollama E2E test (never downloads or substitutes models)."""

    def test_live_ollama_health_and_proposal(self) -> None:
        model_name = os.environ.get("FEATUREGUARD_OLLAMA_MODEL", "qwen2.5-coder:7b")
        base_url = os.environ.get("FEATUREGUARD_OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE_URL)
        provider = OllamaProvider(LLMConfig(model=model_name, base_url=base_url))
        health = provider.check_health()
        if not health.server_reachable or not health.model_available:
            self.skipTest(
                f"Live Ollama unavailable or model {model_name!r} missing: {health.detail}"
            )
        res = run_verification_workflow(
            OrchestrationRequest(
                requirements_text=_REQUIREMENTS_TEXT,
                llm_provider=provider,
                enable_model_enrichment=True,
            )
        )
        self.assertIn(
            res.status,
            {
                WorkflowStatus.AWAITING_MODEL_REVIEW,
                WorkflowStatus.ENRICHMENT_FAILED,
                WorkflowStatus.FAILED,
            },
        )
        self.assertTrue(res.provider_health_summaries)
        self.assertEqual(res.provider_health_summaries[0].status, ProviderHealthStatus.HEALTHY)


if __name__ == "__main__":
    unittest.main()
