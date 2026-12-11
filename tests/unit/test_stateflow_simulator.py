"""Unit tests for immutable AbstractState and deterministic transition simulation."""

import unittest

from featureguard.requirements.models import ProvenanceKind
from featureguard.stateflow import (
    UNKNOWN_VALUE,
    ClaimSourceRef,
    ComparisonOp,
    EntityLifecycleEffect,
    EntityLifecycleOp,
    EntityLifecycleState,
    InitialStateSetup,
    InitialValueSourceKind,
    InitialValueSpec,
    MutationOp,
    StateCondition,
    StateEntity,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    StateVarType,
    TransitionOutcomeKind,
    TriBool,
    create_initial_state,
    evaluate_condition,
    simulate_transition,
)


def _ref(
    req_id: str = "REQ-001",
    ref: str = "action",
    prov: ProvenanceKind = ProvenanceKind.EXPLICIT,
) -> ClaimSourceRef:
    return ClaimSourceRef(req_id, ref, prov)


def _build_inventory_order_model() -> StateModel:
    r_act = _ref("REQ-001", "action")
    r_pre = _ref("REQ-001", "preconditions[0]")
    r_out = _ref("REQ-001", "expected_outcomes[0]")
    return StateModel(
        model_id="SM-sim",
        spec_id="spec-1",
        entities=(
            StateEntity("E-prod", "Product", (r_act,)),
            StateEntity("E-ord", "Order", (r_act,)),
        ),
        variables=(
            StateVariable("Product.inventory", "Product", "inventory", StateVarType.INTEGER, (r_pre,)),
            StateVariable(
                "Order.status",
                "Order",
                "status",
                StateVarType.ENUM,
                (r_act,),
                allowed_values=("active", "cancelled"),
            ),
        ),
        transitions=(
            StateTransition(
                transition_id="T-buy",
                name="Purchase",
                entity_name="Order",
                action_claim=r_act,
                preconditions=(
                    StateCondition("C-inv", "Product.inventory", ComparisonOp.GTE, 1, r_pre),
                ),
                mutations=(
                    StateMutation("M-dec", "Product.inventory", MutationOp.DECREMENT, r_out, operand=1),
                    StateMutation("M-act", "Order.status", MutationOp.SET, r_out, operand="active"),
                ),
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.CREATE, r_act),
            ),
            StateTransition(
                transition_id="T-cancel",
                name="Cancel",
                entity_name="Order",
                action_claim=_ref("REQ-003", "action"),
                preconditions=(
                    StateCondition("C-stat", "Order.status", ComparisonOp.EQ, "active", _ref("REQ-003", "preconditions[0]")),
                ),
                mutations=(
                    StateMutation("M-can", "Order.status", MutationOp.SET, _ref("REQ-003", "expected_outcomes[0]"), operand="cancelled"),
                    StateMutation("M-inc", "Product.inventory", MutationOp.INCREMENT, _ref("REQ-003", "expected_outcomes[1]", ProvenanceKind.INFERRED), operand=1),
                ),
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.DELETE, _ref("REQ-003", "action")),
            ),
        ),
    )


class TestAbstractStateSimulator(unittest.TestCase):
    """Tests for unknown-state handling, tri-valued preconditions, mutations, and lifecycle."""

    def test_unknown_initial_state_never_invents_defaults_and_blocks_transition(self) -> None:
        model = _build_inventory_order_model()
        state = create_initial_state(model, initial_setup=None)
        self.assertIs(state.get_var("Product.inventory"), UNKNOWN_VALUE)
        self.assertIs(state.get_var("Order.status"), UNKNOWN_VALUE)
        self.assertEqual(state.get_entity_state("Order"), EntityLifecycleState.UNKNOWN)

        res = simulate_transition(model, state, "T-buy")
        self.assertEqual(res.precondition_eval, TriBool.UNKNOWN)
        self.assertEqual(res.outcome, TransitionOutcomeKind.BLOCKED_PRECONDITION_UNKNOWN)
        # Input state unchanged; mutations not applied
        self.assertEqual(res.resulting_state, state)
        self.assertEqual(res.applied_mutations, ())

    def test_valid_purchase_then_cancel_then_rejected_second_cancel_and_immutability(self) -> None:
        model = _build_inventory_order_model()
        setup = InitialStateSetup(
            setup_id="init-1",
            initial_values=(
                InitialValueSpec(
                    var_id="Product.inventory",
                    value=1,
                    source_kind=InitialValueSourceKind.SETUP_FIXTURE,
                    fixture_id="seed-stock-1",
                ),
            ),
        )
        s0 = create_initial_state(model, setup)
        self.assertEqual(s0.get_var("Product.inventory"), 1)

        # Step 1: purchase -> inventory=0, status='active', Order=PRESENT, authoritative=True
        r1 = simulate_transition(model, s0, "T-buy")
        self.assertEqual(r1.outcome, TransitionOutcomeKind.APPLIED)
        self.assertEqual(r1.precondition_eval, TriBool.TRUE)
        self.assertTrue(r1.authoritative)
        self.assertEqual(r1.resulting_state.get_var("Product.inventory"), 0)
        self.assertEqual(r1.resulting_state.get_var("Order.status"), "active")
        self.assertEqual(r1.resulting_state.get_entity_state("Order"), EntityLifecycleState.PRESENT)
        # Original state s0 remains immutable
        self.assertEqual(s0.get_var("Product.inventory"), 1)

        # Attempting T-buy again fails precondition (inventory=0 < 1) and entity CREATE
        r_buy_again = simulate_transition(model, r1.resulting_state, "T-buy")
        self.assertEqual(r_buy_again.outcome, TransitionOutcomeKind.REJECTED_PRECONDITION_FALSE)
        self.assertEqual(r_buy_again.resulting_state, r1.resulting_state)

        # Step 2: cancel -> contains INFERRED inventory increment, so authoritative=False
        r2 = simulate_transition(model, r1.resulting_state, "T-cancel")
        self.assertEqual(r2.outcome, TransitionOutcomeKind.APPLIED)
        self.assertFalse(r2.authoritative)
        self.assertEqual(r2.resulting_state.get_var("Order.status"), "cancelled")
        self.assertEqual(r2.resulting_state.get_var("Product.inventory"), 1)
        self.assertEqual(r2.resulting_state.get_entity_state("Order"), EntityLifecycleState.ABSENT)

        # Step 3: second cancel -> rejected FALSE
        r3 = simulate_transition(model, r2.resulting_state, "T-cancel")
        self.assertEqual(r3.outcome, TransitionOutcomeKind.REJECTED_PRECONDITION_FALSE)
        self.assertEqual(r3.resulting_state.get_var("Product.inventory"), 1)

        # Deterministic repeat
        self.assertEqual(simulate_transition(model, s0, "T-buy"), r1)

    def test_lifecycle_already_present_or_absent_and_invalid_initial_setup(self) -> None:
        model = _build_inventory_order_model()
        # Malformed initial setup rejected
        bad_setup = InitialStateSetup(
            setup_id="bad",
            initial_values=(
                InitialValueSpec(
                    "Product.inventory",
                    True,  # bool not allowed for INTEGER
                    InitialValueSourceKind.SETUP_FIXTURE,
                    fixture_id="f1",
                ),
            ),
        )
        with self.assertRaises(ValueError):
            create_initial_state(model, bad_setup)

        # Entity CREATE when already PRESENT rejected even if scalar preconditions pass
        setup = InitialStateSetup(
            setup_id="init-2",
            initial_values=(
                InitialValueSpec(
                    "Product.inventory",
                    5,
                    InitialValueSourceKind.SETUP_FIXTURE,
                    fixture_id="f2",
                ),
            ),
        )
        s0 = create_initial_state(model, setup)
        r1 = simulate_transition(model, s0, "T-buy")
        self.assertEqual(r1.resulting_state.get_entity_state("Order"), EntityLifecycleState.PRESENT)
        r2 = simulate_transition(model, r1.resulting_state, "T-buy")
        self.assertEqual(r2.outcome, TransitionOutcomeKind.REJECTED_PRECONDITION_FALSE)
        self.assertIn("ENTITY_ALREADY_PRESENT", {i.code for i in r2.issues})

    def test_atomic_failure_on_invalid_arithmetic_and_presence_checks(self) -> None:
        r_act = _ref("REQ-001", "action")
        model = StateModel(
            model_id="SM-atom",
            spec_id="spec-1",
            entities=(
                StateEntity("E-prod", "Product", (r_act,)),
                StateEntity("E-ord", "Order", (r_act,)),
            ),
            variables=(
                StateVariable("Product.inventory", "Product", "inventory", StateVarType.INTEGER, (r_act,)),
                StateVariable(
                    "Order.status",
                    "Order",
                    "status",
                    StateVarType.ENUM,
                    (r_act,),
                    allowed_values=("active", "cancelled"),
                ),
            ),
            transitions=(
                StateTransition(
                    transition_id="T-atom",
                    name="Atomic check",
                    entity_name="Order",
                    action_claim=r_act,
                    mutations=(
                        StateMutation("M-set", "Order.status", MutationOp.SET, r_act, operand="active"),
                        StateMutation("M-dec", "Product.inventory", MutationOp.DECREMENT, r_act, operand=1),
                    ),
                ),
                StateTransition(
                    transition_id="T-del",
                    name="Delete order",
                    entity_name="Order",
                    action_claim=r_act,
                    lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.DELETE, r_act),
                ),
            ),
        )
        # Initialize Product.inventory to explicit None (absent, not UNKNOWN_VALUE)
        setup_null = InitialStateSetup(
            setup_id="init-null",
            initial_values=(
                InitialValueSpec(
                    "Product.inventory",
                    None,
                    InitialValueSourceKind.SETUP_FIXTURE,
                    fixture_id="null-inv",
                ),
            ),
        )
        s0 = create_initial_state(model, setup_null)
        # Immutability of AbstractState mappings
        with self.assertRaises(TypeError):
            s0.variables["Product.inventory"] = 5  # type: ignore[index]
        with self.assertRaises(TypeError):
            s0.entities["Order"] = EntityLifecycleState.PRESENT  # type: ignore[index]

        # IS_PRESENT / IS_ABSENT distinguish None from UNKNOWN_VALUE
        inv_var = model.variables[0]
        stat_var = model.variables[1]
        self.assertEqual(
            evaluate_condition(
                StateCondition("C-abs", "Product.inventory", ComparisonOp.IS_ABSENT, None, r_act),
                s0,
                inv_var,
            ),
            TriBool.TRUE,
        )
        self.assertEqual(
            evaluate_condition(
                StateCondition("C-unk", "Order.status", ComparisonOp.IS_ABSENT, None, r_act),
                s0,
                stat_var,
            ),
            TriBool.UNKNOWN,
        )

        # T-atom must fail atomically: Order.status must NOT be set to 'active'
        res_atom = simulate_transition(model, s0, "T-atom")
        self.assertEqual(res_atom.outcome, TransitionOutcomeKind.REJECTED_INVALID_INPUT)
        self.assertEqual(res_atom.applied_mutations, ())
        self.assertIs(res_atom.resulting_state.get_var("Order.status"), UNKNOWN_VALUE)

        # DELETE on UNKNOWN -> ABSENT; second DELETE on ABSENT -> REJECTED_PRECONDITION_FALSE
        d1 = simulate_transition(model, s0, "T-del")
        self.assertEqual(d1.outcome, TransitionOutcomeKind.APPLIED)
        self.assertEqual(d1.resulting_state.get_entity_state("Order"), EntityLifecycleState.ABSENT)
        d2 = simulate_transition(model, d1.resulting_state, "T-del")
        self.assertEqual(d2.outcome, TransitionOutcomeKind.REJECTED_PRECONDITION_FALSE)
        self.assertIn("ENTITY_ALREADY_ABSENT", {i.code for i in d2.issues})


if __name__ == "__main__":
    unittest.main()
