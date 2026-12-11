"""Unit tests for StateFlow domain models, JSON freezing, provenance, and immutability."""

from dataclasses import FrozenInstanceError
import math
import unittest

from featureguard.models import ExecutionTrace, TestSequence, TestStep
from featureguard.oracle.models import AssertionKind
from featureguard.requirements.models import ProvenanceKind
from featureguard.stateflow import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    CandidateScenario,
    ClaimSourceRef,
    ComparisonOp,
    DependencyKind,
    DiagnosticScenarioTrace,
    EntityLifecycleEffect,
    EntityLifecycleOp,
    ExpectedStatusSpec,
    FeatureDependency,
    InitialStateSetup,
    InitialValueSourceKind,
    InitialValueSpec,
    MutationOp,
    ObservationExpectation,
    ScenarioCategory,
    ScenarioStep,
    SetupStepBinding,
    StateCondition,
    StateEntity,
    StateInvariant,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    StateVarType,
    TriBool,
    ValidatedScenario,
    freeze_json_scalar,
    freeze_json_value,
)


def _claim_ref(
    req_id: str = "REQ-001",
    ref: str = "expected_outcomes[0]",
    prov: ProvenanceKind = ProvenanceKind.EXPLICIT,
) -> ClaimSourceRef:
    return ClaimSourceRef(requirement_id=req_id, claim_ref=ref, provenance=prov)


class TestJsonFreezing(unittest.TestCase):
    """Tests for recursive JSON validation, deep freezing, and scalar rules."""

    def test_scalars_bool_vs_int_and_non_finite_floats(self) -> None:
        self.assertIsNone(freeze_json_scalar(None))
        self.assertIs(freeze_json_scalar(True), True)
        self.assertIs(freeze_json_scalar(False), False)
        self.assertEqual(freeze_json_scalar(42), 42)
        self.assertEqual(freeze_json_scalar(3.14), 3.14)
        self.assertEqual(freeze_json_scalar("ok"), "ok")

        for bad_float in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                freeze_json_scalar(bad_float)

        for unsupported in ({1, 2}, b"bytes", object(), lambda x: x):
            with self.assertRaises(ValueError):
                freeze_json_value(unsupported)

    def test_deep_freeze_prevents_mutation_and_enforces_limits(self) -> None:
        raw = {"items": [{"id": 1, "tags": ["a", "b"]}]}
        frozen = freeze_json_value(raw)
        raw["items"][0]["tags"].append("mutated")
        self.assertEqual(frozen["items"][0]["tags"], ("a", "b"))  # type: ignore[index]
        with self.assertRaises(TypeError):
            frozen["items"] = ()  # type: ignore[index]
        with self.assertRaises(TypeError):
            frozen["items"][0]["id"] = 2  # type: ignore[index]

        with self.assertRaises(ValueError):
            freeze_json_value({1: "non-string-key"})
        with self.assertRaises(ValueError):
            freeze_json_value({"a": {"b": {"c": 1}}}, max_depth=2)
        with self.assertRaises(ValueError):
            freeze_json_value([1, 2, 3], max_collection_size=2)


class TestStateFlowModels(unittest.TestCase):
    """Tests for M6.2 domain contracts, provenance, bindings, setup, and scenarios."""

    def test_enums_and_claim_source_ref(self) -> None:
        self.assertEqual(StateVarType.INTEGER, "integer")
        self.assertEqual(ComparisonOp.GTE, "gte")
        self.assertEqual(MutationOp.DECREMENT, "decrement")
        self.assertEqual(EntityLifecycleOp.CREATE, "create")
        self.assertEqual(DependencyKind.INVARIANT_COUPLED, "invariant_coupled")
        self.assertEqual(TriBool.UNKNOWN, "unknown")

        ref = _claim_ref()
        self.assertEqual(ref.provenance, ProvenanceKind.EXPLICIT)
        with self.assertRaises(FrozenInstanceError):
            ref.provenance = ProvenanceKind.INFERRED  # type: ignore[misc]

    def test_state_model_elements_and_per_item_provenance(self) -> None:
        explicit_action = _claim_ref("REQ-003", "action", ProvenanceKind.EXPLICIT)
        inferred_mut_claim = _claim_ref("REQ-003", "expected_outcomes[0]", ProvenanceKind.INFERRED)
        cond = StateCondition(
            condition_id="C-1",
            var_id="Order.status",
            operator=ComparisonOp.EQ,
            expected_value="active",
            source_claim=_claim_ref("REQ-003", "preconditions[0]"),
        )
        mut = StateMutation(
            mutation_id="M-1",
            var_id="Product.inventory",
            operation=MutationOp.INCREMENT,
            operand=1,
            source_claim=inferred_mut_claim,
        )
        lifecycle = EntityLifecycleEffect(
            entity_name="Order",
            operation=EntityLifecycleOp.DELETE,
            source_claim=explicit_action,
            id_var_id="Order.id",
        )
        transition = StateTransition(
            transition_id="T-cancel",
            name="Cancel order",
            entity_name="Order",
            action_claim=explicit_action,
            preconditions=(cond,),
            mutations=(mut,),
            lifecycle_effect=lifecycle,
            expected_statuses=(ExpectedStatusSpec(200, _claim_ref()),),
            expected_observations=(
                ObservationExpectation(
                    kind=AssertionKind.JSON_FIELD_EQUALS,
                    source_claim=_claim_ref(),
                    json_path="status",
                    expected="cancelled",
                ),
            ),
        )
        # Explicit action does not promote inferred mutation provenance
        self.assertEqual(transition.action_claim.provenance, ProvenanceKind.EXPLICIT)
        self.assertEqual(transition.mutations[0].source_claim.provenance, ProvenanceKind.INFERRED)

        entity = StateEntity("E-order", "Order", (explicit_action,))
        var_status = StateVariable(
            var_id="Order.status",
            entity_name="Order",
            name="status",
            var_type=StateVarType.ENUM,
            source_claims=(explicit_action,),
            allowed_values=("active", "cancelled"),
        )
        with self.assertRaises(ValueError):
            StateVariable("V-bad", "Order", "status", StateVarType.ENUM, (explicit_action,))

        inv = StateInvariant("INV-1", "Inventory non-negative", _claim_ref(), condition=cond)
        dep = FeatureDependency(
            dependency_id="DEP-1",
            producer_transition_id="T-create",
            consumer_transition_id="T-cancel",
            shared_var_id="Order.status",
            kind=DependencyKind.PRECONDITION_STATE,
            supporting_claims=(explicit_action,),
        )
        model = StateModel(
            model_id="SM-1",
            spec_id="spec-1",
            entities=(entity,),
            variables=(var_status,),
            transitions=(transition,),
            invariants=(inv,),
            dependencies=(dep,),
        )
        self.assertEqual(model.transitions[0].transition_id, "T-cancel")
        with self.assertRaises(FrozenInstanceError):
            model.spec_id = "other"  # type: ignore[misc]

    def test_expected_status_rejects_bool_and_out_of_range(self) -> None:
        with self.assertRaises(ValueError):
            ExpectedStatusSpec(True, _claim_ref())  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ExpectedStatusSpec(99, _claim_ref())
        with self.assertRaises(ValueError):
            ExpectedStatusSpec(600, _claim_ref())

    def test_action_binding_defaults_and_immutability(self) -> None:
        body = {"nested": [1, 2]}
        binding = ActionBinding(
            transition_id="T-create",
            method="post",
            path_template="/orders",
            body_template=body,
        )
        self.assertEqual(binding.method, "POST")
        self.assertEqual(binding.origin, BindingOrigin.CODE_INTEL_SUGGESTED)
        self.assertEqual(binding.approval_status, BindingApprovalStatus.PENDING_APPROVAL)
        body["nested"].append(3)
        self.assertEqual(binding.body_template["nested"], (1, 2))  # type: ignore[index]

        user_unapproved = ActionBinding(
            transition_id="T-create",
            method="POST",
            path_template="/orders",
            origin=BindingOrigin.USER_EXPLICIT,
        )
        # Approval is never inferred from USER_EXPLICIT origin alone
        self.assertEqual(user_unapproved.approval_status, BindingApprovalStatus.PENDING_APPROVAL)

    def test_initial_state_source_distinctions_and_setup_freezing(self) -> None:
        req_init = InitialValueSpec(
            var_id="Product.inventory",
            value=1,
            source_kind=InitialValueSourceKind.REQUIREMENT_EXPLICIT,
            source_claim=_claim_ref("REQ-001", "preconditions[0]"),
        )
        fix_init = InitialValueSpec(
            var_id="Product.inventory",
            value=1,
            source_kind=InitialValueSourceKind.SETUP_FIXTURE,
            fixture_id="fixture-seed-1",
        )
        self.assertEqual(req_init.value, 1)
        self.assertEqual(fix_init.fixture_id, "fixture-seed-1")

        with self.assertRaises(ValueError):
            InitialValueSpec(
                var_id="Product.inventory",
                value=1,
                source_kind=InitialValueSourceKind.RUNTIME_OBSERVED,
            )

        step = SetupStepBinding(
            setup_step_id="setup-1",
            method="POST",
            path="/seed",
            headers={"X-Env": "test"},
            body={"stock": 1},
        )
        setup = InitialStateSetup(
            setup_id="init-1",
            initial_values=(fix_init,),
            setup_steps=(step,),
        )
        with self.assertRaises(TypeError):
            setup.setup_steps[0].headers["X-Env"] = "prod"  # type: ignore[index]

    def test_scenario_contracts_immutability(self) -> None:
        cand = CandidateScenario(
            scenario_id="SCN-001",
            transition_ids=("T-buy", "T-cancel", "T-cancel"),
            category=ScenarioCategory.REPEATED_ACTION,
        )
        step = ScenarioStep(
            step_index=0,
            transition_id="T-buy",
            precondition_eval=TriBool.TRUE,
            authoritative=True,
        )
        val = ValidatedScenario(
            scenario_id=cand.scenario_id,
            steps=(step,),
            category=cand.category,
            authoritative=True,
            priority=10,
            covered_transition_ids=("T-buy",),
        )
        diag = DiagnosticScenarioTrace(
            scenario_id="SCN-DIAG-1",
            sequence=TestSequence("seq-1", "diag", [TestStep("s1", "POST", "/cancel")]),
            trace=ExecutionTrace("seq-1"),
            notes=("Repeated cancel outcome is unspecified.",),
        )
        self.assertEqual(val.steps[0].precondition_eval, TriBool.TRUE)
        self.assertEqual(diag.notes, ("Repeated cancel outcome is unspecified.",))
        with self.assertRaises(FrozenInstanceError):
            val.authoritative = False  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
