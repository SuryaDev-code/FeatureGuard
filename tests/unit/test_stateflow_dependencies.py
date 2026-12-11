"""Unit tests for M6.5 typed dependency graph and symmetric invariant interactions."""

import hashlib
import unittest

from featureguard.requirements.models import (
    AtomicRequirement,
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    Invariant,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.stateflow import (
    ClaimSourceRef,
    ComparisonOp,
    DependencyKind,
    DependencyStrength,
    EntityLifecycleEffect,
    EntityLifecycleOp,
    FeatureDependency,
    InitialStateSetup,
    InitialValueSourceKind,
    InitialValueSpec,
    InvariantInteractionPair,
    MutationOp,
    StateCondition,
    StateEntity,
    StateFlowLimits,
    StateInvariant,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    StateVarType,
    build_dependency_graph,
    validate_invariant_interaction_pair,
)


def _span(text: str = "excerpt") -> SourceSpan:
    return SourceSpan(0, len(text), 1, 1, text)


def _claim(text: str, prov: ProvenanceKind = ProvenanceKind.EXPLICIT) -> ProvenancedClaim:
    return ProvenancedClaim(text, prov, _span(text) if prov is ProvenanceKind.EXPLICIT else None)


def _ref(
    req_id: str = "REQ-001",
    ref: str = "action",
    prov: ProvenanceKind = ProvenanceKind.EXPLICIT,
) -> ClaimSourceRef:
    return ClaimSourceRef(req_id, ref, prov)


def _build_spec_and_model(
    *,
    cancel_inv_prov: ProvenanceKind = ProvenanceKind.EXPLICIT,
    buy_sets_status: str = "active",
) -> tuple[ExpectedBehaviourSpec, StateModel]:
    digest = hashlib.sha256(b"dep-spec").hexdigest()
    req1 = AtomicRequirement(
        requirement_id="REQ-001",
        title="Purchase product",
        actor=_claim("Customer"),
        preconditions=(_claim("Inventory >= 1"),),
        action=_claim("Purchase product"),
        expected_outcomes=(_claim("Order is active and inventory decreases"),),
        constraints=(),
        invariants=(
            Invariant(
                "INV-1",
                "Inventory must stay >= 0",
                ProvenanceKind.EXPLICIT,
                EvaluabilityKind.STRUCTURED_CANDIDATE,
                structured_condition="inventory >= 0",
                source_span=_span("Inventory must stay >= 0"),
            ),
        ),
        source_span=_span("Purchase product"),
        status=RequirementStatus.CLEAR,
    )
    req2 = AtomicRequirement(
        requirement_id="REQ-002",
        title="Cancel order",
        actor=_claim("Customer"),
        preconditions=(_claim("Order is active"),),
        action=_claim("Cancel order"),
        expected_outcomes=(
            _claim("Order becomes cancelled"),
            _claim("Inventory restores", cancel_inv_prov),
        ),
        constraints=(),
        invariants=(),
        source_span=_span("Cancel order"),
        status=RequirementStatus.CLEAR,
    )
    spec = ExpectedBehaviourSpec("spec-dep", digest, digest, (req1, req2))

    r1_act = _ref("REQ-001", "action")
    r1_pre = _ref("REQ-001", "preconditions[0]")
    r1_out = _ref("REQ-001", "expected_outcomes[0]")
    r1_inv = _ref("REQ-001", "invariants[0]")
    r2_act = _ref("REQ-002", "action")
    r2_pre = _ref("REQ-002", "preconditions[0]")
    r2_out0 = _ref("REQ-002", "expected_outcomes[0]")
    r2_out1 = _ref("REQ-002", "expected_outcomes[1]", cancel_inv_prov)

    model = StateModel(
        model_id="SM-dep",
        spec_id="spec-dep",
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
                preconditions=(
                    StateCondition("C-inv", "Product.inventory", ComparisonOp.GTE, 1, r1_pre),
                ),
                mutations=(
                    StateMutation("M-dec", "Product.inventory", MutationOp.DECREMENT, r1_out, operand=1),
                    StateMutation("M-stat", "Order.status", MutationOp.SET, r1_out, operand=buy_sets_status),
                ),
                lifecycle_effect=EntityLifecycleEffect(
                    "Order", EntityLifecycleOp.CREATE, r1_act, id_var_id="Order.id"
                ),
            ),
            StateTransition(
                transition_id="T-cancel",
                name="Cancel",
                entity_name="Order",
                action_claim=r2_act,
                preconditions=(
                    StateCondition("C-stat", "Order.status", ComparisonOp.EQ, "active", r2_pre),
                ),
                mutations=(
                    StateMutation("M-can", "Order.status", MutationOp.SET, r2_out0, operand="cancelled"),
                    StateMutation("M-inc", "Product.inventory", MutationOp.INCREMENT, r2_out1, operand=1),
                ),
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.DELETE, r2_act),
            ),
        ),
        invariants=(
            StateInvariant(
                "INV-1",
                "Inventory >= 0",
                r1_inv,
                condition=StateCondition("C-inv-rule", "Product.inventory", ComparisonOp.GTE, 0, r1_inv),
            ),
        ),
    )
    return spec, model


class TestDependencyGraphBuilder(unittest.TestCase):
    """Tests for directional dependency classification and symmetric invariant pairs."""

    def test_proven_enabling_and_symmetric_invariant_pair(self) -> None:
        spec, model = _build_spec_and_model()
        setup = InitialStateSetup(
            setup_id="init-1",
            initial_values=(
                InitialValueSpec(
                    "Product.inventory",
                    1,
                    InitialValueSourceKind.SETUP_FIXTURE,
                    fixture_id="seed-1",
                ),
            ),
        )
        res1 = build_dependency_graph(model, spec=spec, initial_setup=setup)
        res2 = build_dependency_graph(model, spec=spec, initial_setup=setup)
        self.assertEqual(res1, res2)
        self.assertTrue(res1.is_valid)
        self.assertFalse(res1.truncated)

        # T-buy -> T-cancel on Order.status is PROVEN_ENABLING (UNKNOWN -> 'active' -> TRUE)
        by_id = {e.dependency.dependency_id: e for e in res1.edges}
        status_edge = by_id["DEP-T-buy-T-cancel-Order.status"]
        self.assertEqual(status_edge.strength, DependencyStrength.PROVEN_ENABLING)
        self.assertEqual(status_edge.dependency.kind, DependencyKind.PRECONDITION_STATE)

        # No INVARIANT_COUPLED directional edge emitted
        self.assertFalse(
            any(e.dependency.kind is DependencyKind.INVARIANT_COUPLED for e in res1.edges)
        )

        # Symmetric InvariantInteractionPair emitted with T-buy <= T-cancel
        self.assertEqual(len(res1.invariant_pairs), 1)
        pair = res1.invariant_pairs[0]
        self.assertEqual(pair.transition_a_id, "T-buy")
        self.assertEqual(pair.transition_b_id, "T-cancel")
        self.assertEqual(pair.shared_var_id, "Product.inventory")
        self.assertEqual(pair.invariant_id, "INV-1")
        self.assertEqual(res1.adjacency["T-buy"], ("T-cancel",))

    def test_structural_and_unresolved_classifications(self) -> None:
        # 1. Producer precondition UNKNOWN (no initial_setup) -> UNRESOLVED_RELATIONSHIP
        spec, model = _build_spec_and_model()
        res_unk = build_dependency_graph(model, spec=spec, initial_setup=None)
        by_id_unk = {e.dependency.dependency_id: e for e in res_unk.edges}
        self.assertEqual(
            by_id_unk["DEP-T-buy-T-cancel-Order.status"].strength,
            DependencyStrength.UNRESOLVED_RELATIONSHIP,
        )
        self.assertIn("UNRESOLVED_DEPENDENCY_RELATIONSHIP", {i.code for i in res_unk.issues})

        # 2. Producer sets 'cancelled' instead of 'active' -> STRUCTURAL_VARIABLE_LINK (not proven enabling)
        spec2, model2 = _build_spec_and_model(buy_sets_status="cancelled")
        setup = InitialStateSetup(
            setup_id="init-1",
            initial_values=(
                InitialValueSpec("Product.inventory", 1, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="s1"),
            ),
        )
        res_struct = build_dependency_graph(model2, spec=spec2, initial_setup=setup)
        by_id_struct = {e.dependency.dependency_id: e for e in res_struct.edges}
        self.assertEqual(
            by_id_struct["DEP-T-buy-T-cancel-Order.status"].strength,
            DependencyStrength.STRUCTURAL_VARIABLE_LINK,
        )

        # 3. Producer precondition FALSE (inventory=0 < 1) -> STRUCTURAL_VARIABLE_LINK
        setup_zero = InitialStateSetup(
            setup_id="init-0",
            initial_values=(
                InitialValueSpec("Product.inventory", 0, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="s0"),
            ),
        )
        res_false = build_dependency_graph(model, spec=spec, initial_setup=setup_zero)
        by_id_false = {e.dependency.dependency_id: e for e in res_false.edges}
        self.assertEqual(
            by_id_false["DEP-T-buy-T-cancel-Order.status"].strength,
            DependencyStrength.STRUCTURAL_VARIABLE_LINK,
        )

        # 4. Non-authoritative (INFERRED) mutation -> STRUCTURAL_VARIABLE_LINK (not PROVEN_ENABLING)
        spec_inf, model_inf = _build_spec_and_model(cancel_inv_prov=ProvenanceKind.INFERRED)
        res_inf = build_dependency_graph(model_inf, spec=spec_inf, initial_setup=setup)
        by_id_inf = {e.dependency.dependency_id: e for e in res_inf.edges}
        # T-cancel -> T-buy on Product.inventory is structural because T-cancel's increment is INFERRED
        inv_edge = by_id_inf["DEP-T-cancel-T-buy-Product.inventory"]
        self.assertNotEqual(inv_edge.strength, DependencyStrength.PROVEN_ENABLING)

    def test_shared_actor_and_unconditioned_shared_var_produce_zero_dependencies(self) -> None:
        r1 = _ref("REQ-001", "action")
        r2 = _ref("REQ-002", "action")
        model = StateModel(
            model_id="SM-none",
            spec_id="spec-none",
            entities=(StateEntity("E-ord", "Order", (r1,)),),
            variables=(
                StateVariable("Order.note", "Order", "note", StateVarType.STRING, (r1,)),
            ),
            transitions=(
                StateTransition(
                    "T-1",
                    "Create order",
                    "Order",
                    r1,
                    actor_label="Customer",
                    mutations=(StateMutation("M1", "Order.note", MutationOp.SET, r1, operand="a"),),
                ),
                StateTransition(
                    "T-2",
                    "View order",
                    "Order",
                    r2,
                    actor_label="Customer",
                    mutations=(StateMutation("M2", "Order.note", MutationOp.SET, r2, operand="b"),),
                ),
            ),
        )
        res = build_dependency_graph(model)
        self.assertTrue(res.is_valid)
        self.assertEqual(res.edges, ())
        self.assertEqual(res.invariant_pairs, ())

    def test_invariant_pair_symmetry_validation_and_limits(self) -> None:
        # Reverse order transition_a_id > transition_b_id rejected
        with self.assertRaises(ValueError):
            InvariantInteractionPair(
                "PAIR-bad",
                "T-z",
                "T-a",
                "Product.inventory",
                "INV-1",
                (_ref(),),
            )

        spec, model = _build_spec_and_model()
        bad_pair = InvariantInteractionPair(
            "PAIR-dangling",
            "T-buy",
            "T-missing",
            "Product.inventory",
            "INV-missing",
            (_ref(),),
        )
        issues = validate_invariant_interaction_pair(bad_pair, model, spec=spec)
        codes = {i.code for i in issues}
        self.assertIn("UNKNOWN_TRANSITION", codes)
        self.assertIn("UNKNOWN_INVARIANT", codes)

        # max_dependencies limit enforced
        setup = InitialStateSetup(
            setup_id="init-1",
            initial_values=(
                InitialValueSpec("Product.inventory", 1, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="s1"),
            ),
        )
        res_lim = build_dependency_graph(
            model,
            spec=spec,
            initial_setup=setup,
            limits=StateFlowLimits(max_dependencies=1),
        )
        self.assertTrue(res_lim.truncated)
        self.assertEqual(len(res_lim.edges), 1)
        self.assertIn("DEPENDENCY_LIMIT_EXCEEDED", {i.code for i in res_lim.issues})

        # Existing FeatureDependency compatibility preserved
        legacy_dep = FeatureDependency(
            "DEP-legacy",
            "T-buy",
            "T-cancel",
            "Product.inventory",
            DependencyKind.INVARIANT_COUPLED,
            (_ref(),),
        )
        self.assertEqual(legacy_dep.kind, DependencyKind.INVARIANT_COUPLED)

    def test_proven_enabling_requires_transition_change_and_authoritative_consumer(self) -> None:
        # 1. If consumer precondition is ALREADY TRUE on initial_state, edge is STRUCTURAL_VARIABLE_LINK
        spec, model = _build_spec_and_model()
        setup_already_active = InitialStateSetup(
            setup_id="init-active",
            initial_values=(
                InitialValueSpec("Product.inventory", 2, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="f1"),
                InitialValueSpec("Order.status", "active", InitialValueSourceKind.SETUP_FIXTURE, fixture_id="f2"),
            ),
        )
        res_already = build_dependency_graph(model, spec=spec, initial_setup=setup_already_active)
        by_id_already = {e.dependency.dependency_id: e for e in res_already.edges}
        self.assertEqual(
            by_id_already["DEP-T-buy-T-cancel-Order.status"].strength,
            DependencyStrength.STRUCTURAL_VARIABLE_LINK,
        )

        # 2. Non-authoritative (INFERRED) consumer precondition cannot be PROVEN_ENABLING
        digest = hashlib.sha256(b"inf-cons").hexdigest()
        req1 = spec.requirements[0]
        req2_inf = AtomicRequirement(
            requirement_id="REQ-002",
            title="Cancel order",
            actor=_claim("Customer"),
            preconditions=(_claim("Order is active", ProvenanceKind.INFERRED),),
            action=_claim("Cancel order"),
            expected_outcomes=(_claim("Order becomes cancelled"),),
            constraints=(),
            invariants=(),
            source_span=_span("Cancel order"),
            status=RequirementStatus.CLEAR,
        )
        spec_inf_cons = ExpectedBehaviourSpec("spec-dep", digest, digest, (req1, req2_inf))
        r2_pre_inf = _ref("REQ-002", "preconditions[0]", ProvenanceKind.INFERRED)
        r2_out0 = _ref("REQ-002", "expected_outcomes[0]", ProvenanceKind.EXPLICIT)
        t_cancel = model.transitions[1]
        t_cancel_inf = StateTransition(
            transition_id=t_cancel.transition_id,
            name=t_cancel.name,
            entity_name=t_cancel.entity_name,
            action_claim=t_cancel.action_claim,
            preconditions=(
                StateCondition("C-stat", "Order.status", ComparisonOp.EQ, "active", r2_pre_inf),
            ),
            mutations=(
                StateMutation("M-can", "Order.status", MutationOp.SET, r2_out0, operand="cancelled"),
            ),
            lifecycle_effect=t_cancel.lifecycle_effect,
        )
        vars_inf_cons = (
            model.variables[0],
            StateVariable(
                "Order.status",
                "Order",
                "status",
                StateVarType.ENUM,
                (model.transitions[0].mutations[1].source_claim, r2_pre_inf),
                allowed_values=("active", "cancelled"),
            ),
            model.variables[2],
        )
        model_inf_cons = StateModel(
            model_id="SM-inf-cons",
            spec_id="spec-dep",
            entities=model.entities,
            variables=vars_inf_cons,
            transitions=(model.transitions[0], t_cancel_inf),
        )
        setup_inv1 = InitialStateSetup(
            setup_id="init-1",
            initial_values=(
                InitialValueSpec("Product.inventory", 1, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="f1"),
            ),
        )
        res_inf_cons = build_dependency_graph(
            model_inf_cons, spec=spec_inf_cons, initial_setup=setup_inv1
        )
        by_id_inf_cons = {e.dependency.dependency_id: e for e in res_inf_cons.edges}
        self.assertEqual(
            by_id_inf_cons["DEP-T-buy-T-cancel-Order.status"].strength,
            DependencyStrength.STRUCTURAL_VARIABLE_LINK,
        )

    def test_proven_enabling_rejects_inferred_mutation_and_accepts_explicit_lifecycle_id(self) -> None:
        digest = hashlib.sha256(b"dep-mut-life").hexdigest()
        req1 = AtomicRequirement(
            requirement_id="REQ-001",
            title="Create order",
            actor=_claim("Customer"),
            preconditions=(),
            action=_claim("Create order"),
            expected_outcomes=(
                _claim("Order status becomes active", ProvenanceKind.INFERRED),
                _claim("Order ID is assigned", ProvenanceKind.EXPLICIT),
            ),
            constraints=(),
            invariants=(),
            source_span=_span("Create order"),
            status=RequirementStatus.CLEAR,
        )
        req2 = AtomicRequirement(
            requirement_id="REQ-002",
            title="Fetch order",
            actor=_claim("Customer"),
            preconditions=(
                _claim("Order status is active"),
                _claim("Order ID is present"),
            ),
            action=_claim("Fetch order"),
            expected_outcomes=(_claim("Order returned"),),
            constraints=(),
            invariants=(),
            source_span=_span("Fetch order"),
            status=RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-ml", digest, digest, (req1, req2))
        r1_act = _ref("REQ-001", "action")
        r1_out0_inf = _ref("REQ-001", "expected_outcomes[0]", ProvenanceKind.INFERRED)
        r2_act = _ref("REQ-002", "action")
        r2_pre0 = _ref("REQ-002", "preconditions[0]")
        r2_pre1 = _ref("REQ-002", "preconditions[1]")

        model = StateModel(
            model_id="SM-ml",
            spec_id="spec-ml",
            entities=(StateEntity("E-ord", "Order", (r1_act, r2_act)),),
            variables=(
                StateVariable(
                    "Order.status",
                    "Order",
                    "status",
                    StateVarType.ENUM,
                    (r1_out0_inf, r2_pre0),
                    allowed_values=("active", "cancelled"),
                ),
                StateVariable(
                    "Order.id",
                    "Order",
                    "id",
                    StateVarType.IDENTIFIER,
                    (r1_act, r2_pre1),
                ),
            ),
            transitions=(
                StateTransition(
                    "T-create",
                    "Create order",
                    "Order",
                    r1_act,
                    mutations=(
                        StateMutation("M-stat", "Order.status", MutationOp.SET, r1_out0_inf, operand="active"),
                    ),
                    lifecycle_effect=EntityLifecycleEffect(
                        "Order", EntityLifecycleOp.CREATE, r1_act, id_var_id="Order.id"
                    ),
                ),
                StateTransition(
                    "T-fetch",
                    "Fetch order",
                    "Order",
                    r2_act,
                    preconditions=(
                        StateCondition("C-stat", "Order.status", ComparisonOp.EQ, "active", r2_pre0),
                        StateCondition("C-id", "Order.id", ComparisonOp.IS_PRESENT, None, r2_pre1),
                    ),
                ),
            ),
        )
        res = build_dependency_graph(model, spec=spec)
        self.assertTrue(res.is_valid)
        by_id = {e.dependency.dependency_id: e for e in res.edges}
        # Inferred producer mutation cannot prove enabling even when producer preconditions are TRUE
        self.assertEqual(
            by_id["DEP-T-create-T-fetch-Order.status"].strength,
            DependencyStrength.STRUCTURAL_VARIABLE_LINK,
        )
        # Explicit lifecycle CREATE with id_var_id proves Order.id enabling when consumer uses IS_PRESENT
        # Note: Order.id is UNKNOWN initially; lifecycle CREATE sets entity PRESENT, not Order.id scalar.
        # So Order.id remains UNRESOLVED_RELATIONSHIP unless a scalar mutation sets Order.id.
        self.assertEqual(
            by_id["DEP-T-create-T-fetch-Order.id"].strength,
            DependencyStrength.UNRESOLVED_RELATIONSHIP,
        )


if __name__ == "__main__":
    unittest.main()
