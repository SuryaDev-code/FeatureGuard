"""Unit tests for M6.7 unified orchestration."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.llm.base import LLMProvider, LLMRequest, LLMResponse
from featureguard.oracle.models import AssertionKind
from featureguard.orchestrator import (
    OrchestrationLimits,
    OrchestrationRequest,
    StageStatus,
    WorkflowStatus,
    run_verification_workflow,
)
from featureguard.requirements.models import (
    AmbiguityFlag,
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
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
    StateFlowLimits,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    StateVarType,
)


def _span(text: str = "excerpt") -> SourceSpan:
    return SourceSpan(0, len(text), 1, 1, text)


def _claim(text: str, prov: ProvenanceKind = ProvenanceKind.EXPLICIT) -> ProvenancedClaim:
    return ProvenancedClaim(text, prov, _span(text) if prov is ProvenanceKind.EXPLICIT else None)


def _ref(req_id: str, ref: str, prov: ProvenanceKind = ProvenanceKind.EXPLICIT) -> ClaimSourceRef:
    return ClaimSourceRef(req_id, ref, prov)


class _FakeLLMProvider:
    """Deterministic fake LLMProvider returning grounded requirement JSON."""

    def __init__(self, payload: dict[str, object]) -> None:
        self._payload = payload

    def generate(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(
            raw_text=json.dumps(self._payload),
            provider="fake",
            model="fake-local",
            latency_ms=1.0,
        )


def _build_two_req_model_and_spec(
    *,
    needs_clarification: bool = False,
) -> tuple[ExpectedBehaviourSpec, StateModel, InitialStateSetup, dict[str, ActionBinding]]:
    digest = hashlib.sha256(b"orch-spec").hexdigest()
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
        status=RequirementStatus.NEEDS_CLARIFICATION if needs_clarification else RequirementStatus.CLEAR,
        ambiguities=(
            (AmbiguityFlag("AMB-1", "Unclear currency", "Which currency?"),)
            if needs_clarification
            else ()
        ),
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
    spec = ExpectedBehaviourSpec(
        "spec-orch",
        digest,
        digest,
        (req1, req2),
        clarification_questions=("Which currency?",) if needs_clarification else (),
    )

    r1_act = _ref("REQ-001", "action")
    r1_pre = _ref("REQ-001", "preconditions[0]")
    r1_out = _ref("REQ-001", "expected_outcomes[0]")
    r2_act = _ref("REQ-002", "action")
    r2_pre = _ref("REQ-002", "preconditions[0]")
    r2_out = _ref("REQ-002", "expected_outcomes[0]")

    model = StateModel(
        model_id="SM-orch",
        spec_id="spec-orch",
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
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.CREATE, r1_act),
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

    setup = InitialStateSetup(
        setup_id="setup-orch",
        initial_values=(
            InitialValueSpec("Product.inventory", 1, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="seed"),
        ),
    )
    bindings = {
        "T-buy": ActionBinding(
            "T-buy",
            "POST",
            "/orders",
            headers={"Authorization": "Bearer super-secret-token-value"},
            body_template={"password": "my-secret-password"},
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


class TestOrchestrator(unittest.TestCase):
    """Unit tests for M6.7 unified orchestration."""

    def test_request_validation_and_fake_llm_skeleton_model(self) -> None:
        with self.assertRaises(ValueError):
            OrchestrationRequest()
        with self.assertRaises(ValueError):
            OrchestrationRequest(requirements_text="A user can log in.")

        req_text = "Customer can create an order."
        fake_llm: LLMProvider = _FakeLLMProvider(
            {
                "requirements": [
                    {
                        "title": "Create order",
                        "actor": {"text": "Customer", "provenance": "explicit", "excerpt": "Customer"},
                        "preconditions": [],
                        "action": {"text": "create an order", "provenance": "explicit", "excerpt": "create an order"},
                        "expected_outcomes": [],
                        "constraints": [],
                        "invariants": [],
                        "status": "clear",
                        "ambiguities": [],
                        "excerpt": "Customer can create an order.",
                    }
                ],
                "global_invariants": [],
            }
        )
        res = run_verification_workflow(
            OrchestrationRequest(requirements_text=req_text, llm_provider=fake_llm)
        )
        self.assertEqual(res.status, WorkflowStatus.AWAITING_MODEL_ENRICHMENT)
        self.assertIsNotNone(res.spec_id)
        self.assertIn("SKELETON_MODEL_NO_TYPED_STATE", {d.code for d in res.diagnostics})

    def test_clarification_gate_and_invalid_target_url(self) -> None:
        spec, model, setup, bindings = _build_two_req_model_and_spec(needs_clarification=True)
        res_clar = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                state_model=model,
                initial_setup=setup,
                action_bindings=bindings,
                require_clarifications_resolved=True,
            )
        )
        self.assertEqual(res_clar.status, WorkflowStatus.AWAITING_CLARIFICATION)
        self.assertIn("CLARIFICATION_REQUIRED", {d.code for d in res_clar.diagnostics})

        # Invalid target URL (metadata IP) rejected before execution
        spec_clear, _, _, _ = _build_two_req_model_and_spec(needs_clarification=False)
        res_bad_url = run_verification_workflow(
            OrchestrationRequest(
                spec=spec_clear,
                target_base_url="http://169.254.169.254/latest/meta-data/",
            )
        )
        self.assertEqual(res_bad_url.status, WorkflowStatus.FAILED)
        self.assertEqual(res_bad_url.stage_summaries[0].status, StageStatus.FAILED)

    def test_separated_approval_gates_and_strict_bundle_mixed_ready_blocked(self) -> None:
        spec, model, setup, bindings = _build_two_req_model_and_spec()

        # 1. Missing binding
        res_missing = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                state_model=model,
                initial_setup=setup,
                action_bindings={"T-buy": bindings["T-buy"]},
            )
        )
        self.assertEqual(res_missing.status, WorkflowStatus.AWAITING_MISSING_BINDINGS)

        # 2. Pending approval
        pending_bindings = dict(bindings)
        pending_bindings["T-cancel"] = ActionBinding(
            "T-cancel",
            "POST",
            "/orders/{{order_id}}/cancel",
            approval_status=BindingApprovalStatus.PENDING_APPROVAL,
        )
        res_pending = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                state_model=model,
                initial_setup=setup,
                action_bindings=pending_bindings,
            )
        )
        # Note: T-buy is READY while T-cancel is PENDING -> STRICT_BUNDLE blocks entire bundle
        self.assertEqual(res_pending.status, WorkflowStatus.AWAITING_BINDING_APPROVAL)
        assert res_pending.compilation_summary is not None
        self.assertTrue(res_pending.compilation_summary.ready_sequence_ids)
        self.assertTrue(res_pending.compilation_summary.blocked_scenarios)
        self.assertIsNone(res_pending.execution_summary)

        # 3. Rejected binding
        rejected_bindings = dict(bindings)
        rejected_bindings["T-cancel"] = ActionBinding(
            "T-cancel",
            "POST",
            "/orders/{{order_id}}/cancel",
            approval_status=BindingApprovalStatus.REJECTED,
        )
        res_rejected = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                state_model=model,
                initial_setup=setup,
                action_bindings=rejected_bindings,
            )
        )
        self.assertEqual(res_rejected.status, WorkflowStatus.AWAITING_BINDING_REPLACEMENT)

        # 4. Unauthorized setup
        setup_with_step = InitialStateSetup(
            setup_id="setup-step",
            initial_values=setup.initial_values,
            setup_steps=(SetupStepBinding("seed-1", "POST", "/seed"),),
        )
        res_unauth_setup = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                state_model=model,
                initial_setup=setup_with_step,
                action_bindings=bindings,
                setup_authorized=False,
            )
        )
        self.assertEqual(res_unauth_setup.status, WorkflowStatus.AWAITING_SETUP_AUTHORIZATION)

        # 5. Authorized but unverified setup
        res_unver_setup = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                state_model=model,
                initial_setup=setup_with_step,
                action_bindings=bindings,
                setup_authorized=True,
            )
        )
        self.assertEqual(res_unver_setup.status, WorkflowStatus.AWAITING_SETUP_VERIFICATION)

    def test_zero_scenarios_gen_failure_and_compiled_no_target(self) -> None:
        spec, model, setup, bindings = _build_two_req_model_and_spec()

        # Compiled with no target_base_url -> COMPILED_NO_TARGET
        res_no_target = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                state_model=model,
                initial_setup=setup,
                action_bindings=bindings,
                target_base_url=None,
            )
        )
        self.assertEqual(res_no_target.status, WorkflowStatus.COMPILED_NO_TARGET)
        self.assertIsNotNone(res_no_target.compilation_summary)
        self.assertIsNone(res_no_target.execution_summary)
        self.assertIsNone(res_no_target.verification_report)

        # Model with typed variable and transition whose precondition is UNKNOWN (no initial_setup) -> NO_AUTHORITATIVE_SCENARIOS
        uninit_model = StateModel(
            model_id="SM-no-auth-scn",
            spec_id=spec.spec_id,
            entities=(model.entities[0],),
            variables=(model.variables[0],),
            transitions=(
                StateTransition(
                    transition_id="T-buy-only",
                    name="Purchase",
                    entity_name="Product",
                    action_claim=model.transitions[0].action_claim,
                    preconditions=model.transitions[0].preconditions,
                ),
            ),
        )
        res_no_scn = run_verification_workflow(
            OrchestrationRequest(spec=spec, state_model=uninit_model)
        )
        self.assertEqual(res_no_scn.status, WorkflowStatus.NO_AUTHORITATIVE_SCENARIOS)

        # Invalid StateModel -> FAILED
        bad_model = StateModel(
            model_id="SM-bad",
            spec_id="wrong-spec-id",
            variables=(model.variables[0],),
        )
        res_bad = run_verification_workflow(
            OrchestrationRequest(spec=spec, state_model=bad_model)
        )
        self.assertEqual(res_bad.status, WorkflowStatus.FAILED)

    def test_m5_code_scan_isolation_determinism_secret_safety_and_immutability(self) -> None:
        spec, model, setup, bindings = _build_two_req_model_and_spec()
        snap_spec = copy.deepcopy(spec)
        snap_model = copy.deepcopy(model)
        snap_setup = copy.deepcopy(setup)

        with tempfile.TemporaryDirectory() as tmpdir:
            missing_dir = Path(tmpdir) / "does-not-exist"
            req = OrchestrationRequest(
                spec=spec,
                state_model=model,
                initial_setup=setup,
                action_bindings=bindings,
                candidate_root_path=missing_dir,
                limits=OrchestrationLimits(stateflow=StateFlowLimits()),
            )
            res1 = run_verification_workflow(req)
            res2 = run_verification_workflow(req)

        self.assertEqual(res1, res2)
        self.assertEqual(res1.status, WorkflowStatus.COMPILED_NO_TARGET)
        # M5 failure recorded without aborting workflow
        code_stage = next(s for s in res1.stage_summaries if s.stage == "code_intel")
        self.assertEqual(code_stage.status, StageStatus.FAILED)
        self.assertIn("CODE_INTEL_FAILED", {d.code for d in res1.diagnostics})

        # Secret safety: tokens/passwords never appear in workflow_id or diagnostics
        self.assertNotIn("super-secret-token-value", res1.workflow_id)
        self.assertNotIn("my-secret-password", res1.workflow_id)
        for d in res1.diagnostics:
            self.assertNotIn("super-secret-token-value", d.message)
            self.assertNotIn("my-secret-password", d.message)

        # Inputs unmutated
        self.assertEqual(spec, snap_spec)
        self.assertEqual(model, snap_model)
        self.assertEqual(setup, snap_setup)

    def test_request_and_result_immutability_with_mutable_dict_and_list_inputs(self) -> None:
        from types import MappingProxyType

        spec, model, setup, bindings = _build_two_req_model_and_spec()
        mutable_bindings = dict(bindings)
        req = OrchestrationRequest(
            spec=spec,
            state_model=model,
            initial_setup=setup,
            action_bindings=mutable_bindings,
        )
        # Mutating caller dict after request creation does not affect frozen request
        mutable_bindings.clear()
        self.assertIsInstance(req.action_bindings, MappingProxyType)
        self.assertEqual(len(req.action_bindings), 2)
        with self.assertRaises(TypeError):
            req.action_bindings["T-extra"] = bindings["T-buy"]  # type: ignore[index]

        res = run_verification_workflow(req)
        assert res.compilation_summary is not None
        self.assertIsInstance(res.compilation_summary.blocked_scenarios, MappingProxyType)
        self.assertIsInstance(res.compilation_summary.oracle_statuses, MappingProxyType)
        with self.assertRaises(TypeError):
            res.compilation_summary.oracle_statuses["x"] = "y"  # type: ignore[index]
        with self.assertRaises(AttributeError):
            res.status = WorkflowStatus.FAILED  # type: ignore[misc]

    def test_unexpected_module_exceptions_and_secret_safety_in_str_repr(self) -> None:
        from unittest.mock import patch

        class _BoomLLM:
            def generate(self, request: LLMRequest) -> LLMResponse:
                raise RuntimeError("boom with secret-token-999")

        res_llm_boom = run_verification_workflow(
            OrchestrationRequest(
                requirements_text="Customer can order.",
                llm_provider=_BoomLLM(),
            )
        )
        self.assertEqual(res_llm_boom.status, WorkflowStatus.FAILED)
        self.assertIn(
            "REQUIREMENT_ANALYSIS_UNEXPECTED_ERROR",
            {d.code for d in res_llm_boom.diagnostics},
        )
        self.assertNotIn("secret-token-999", repr(res_llm_boom))

        spec, model, setup, bindings = _build_two_req_model_and_spec()
        # Different non-sensitive structural input -> different workflow_id
        req_base = OrchestrationRequest(
            spec=spec,
            state_model=model,
            initial_setup=setup,
            action_bindings=bindings,
        )
        req_diff_diag = OrchestrationRequest(
            spec=spec,
            state_model=model,
            initial_setup=setup,
            action_bindings=bindings,
            include_diagnostic_scenarios=True,
        )
        res_base = run_verification_workflow(req_base)
        res_diff = run_verification_workflow(req_diff_diag)
        self.assertNotEqual(res_base.workflow_id, res_diff.workflow_id)

        # Unexpected M2 exception -> FAILED without VerificationReport
        with patch("featureguard.orchestrator.run_sequence", side_effect=RuntimeError("m2-boom")):
            res_m2_boom = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    state_model=model,
                    initial_setup=setup,
                    action_bindings=bindings,
                    target_base_url="http://127.0.0.1:8000",
                )
            )
        self.assertEqual(res_m2_boom.status, WorkflowStatus.FAILED)
        self.assertIsNone(res_m2_boom.verification_report)
        self.assertIn("EXECUTION_UNEXPECTED_ERROR", {d.code for d in res_m2_boom.diagnostics})

        # Unexpected M4 exception -> FAILED without VerificationReport
        with patch("featureguard.orchestrator.run_sequence") as mock_run, patch(
            "featureguard.orchestrator.evaluate_spec", side_effect=RuntimeError("m4-boom")
        ):
            from featureguard.models import ExecutionTrace

            mock_run.side_effect = lambda url, seq, **kw: ExecutionTrace(sequence_id=seq.sequence_id)
            res_m4_boom = run_verification_workflow(
                OrchestrationRequest(
                    spec=spec,
                    state_model=model,
                    initial_setup=setup,
                    action_bindings=bindings,
                    target_base_url="http://127.0.0.1:8000",
                )
            )
        self.assertEqual(res_m4_boom.status, WorkflowStatus.FAILED)
        self.assertIsNone(res_m4_boom.verification_report)
        self.assertIn(
            "ORACLE_EVALUATION_UNEXPECTED_ERROR",
            {d.code for d in res_m4_boom.diagnostics},
        )

    def test_simultaneous_blockers_priority_and_strict_bundle_same_req_mixed(self) -> None:
        spec, model, setup, bindings = _build_two_req_model_and_spec()
        # Simultaneous unauthorized setup + pending binding -> AWAITING_SETUP_AUTHORIZATION wins
        setup_step = InitialStateSetup(
            setup_id="setup-multi",
            initial_values=setup.initial_values,
            setup_steps=(SetupStepBinding("seed-1", "POST", "/seed"),),
        )
        pending_bindings = dict(bindings)
        pending_bindings["T-cancel"] = ActionBinding(
            "T-cancel",
            "POST",
            "/orders/{{order_id}}/cancel",
            approval_status=BindingApprovalStatus.PENDING_APPROVAL,
        )
        res_multi = run_verification_workflow(
            OrchestrationRequest(
                spec=spec,
                state_model=model,
                initial_setup=setup_step,
                action_bindings=pending_bindings,
                setup_authorized=False,
            )
        )
        self.assertEqual(res_multi.status, WorkflowStatus.AWAITING_SETUP_AUTHORIZATION)
        self.assertIsNone(res_multi.execution_summary)


if __name__ == "__main__":
    unittest.main()
