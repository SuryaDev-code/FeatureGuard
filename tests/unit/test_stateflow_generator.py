"""Unit tests for M6.5C deterministic, bounded StateFlow scenario generation."""

import hashlib
import unittest

from featureguard.oracle.models import AssertionKind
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
    DependencyGraphResult,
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
    ObservationExpectation,
    ScenarioCategory,
    StateCondition,
    StateEntity,
    StateFlowLimits,
    StateInvariant,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    StateVarType,
    TriBool,
    TypedDependencyEdge,
    build_dependency_graph,
    build_state_model,
    generate_scenarios,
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


def _build_order_inventory_fixture() -> tuple[ExpectedBehaviourSpec, StateModel, InitialStateSetup]:
    digest = hashlib.sha256(b"gen-spec").hexdigest()
    req1 = AtomicRequirement(
        requirement_id="REQ-001",
        title="Purchase product",
        actor=_claim("Customer"),
        preconditions=(_claim("Inventory >= 1"),),
        action=_claim("Purchase product"),
        expected_outcomes=(_claim("Order created and inventory decremented"),),
        constraints=(),
        invariants=(
            Invariant(
                "INV-1",
                "Inventory >= 0",
                ProvenanceKind.EXPLICIT,
                EvaluabilityKind.STRUCTURED_CANDIDATE,
                structured_condition="inventory >= 0",
                source_span=_span("Inventory >= 0"),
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
        expected_outcomes=(_claim("Order cancelled"),),
        constraints=(_claim("Order can only be cancelled once"),),
        invariants=(),
        source_span=_span("Cancel order"),
        status=RequirementStatus.CLEAR,
    )
    spec = ExpectedBehaviourSpec("spec-gen", digest, digest, (req1, req2))

    r1_act = _ref("REQ-001", "action")
    r1_pre = _ref("REQ-001", "preconditions[0]")
    r1_out = _ref("REQ-001", "expected_outcomes[0]")
    r1_inv = _ref("REQ-001", "invariants[0]")
    r2_act = _ref("REQ-002", "action")
    r2_pre = _ref("REQ-002", "preconditions[0]")
    r2_out = _ref("REQ-002", "expected_outcomes[0]")
    r2_con = _ref("REQ-002", "constraints[0]")

    model = StateModel(
        model_id="SM-gen",
        spec_id="spec-gen",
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
                preconditions=(
                    StateCondition("C-inv", "Product.inventory", ComparisonOp.GTE, 1, r1_pre),
                ),
                mutations=(
                    StateMutation("M-dec", "Product.inventory", MutationOp.DECREMENT, r1_out, operand=1),
                    StateMutation("M-stat", "Order.status", MutationOp.SET, r1_out, operand="active"),
                ),
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.CREATE, r1_act),
                expected_observations=(
                    ObservationExpectation(
                        kind=AssertionKind.JSON_FIELD_EQUALS,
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
                preconditions=(
                    StateCondition("C-stat", "Order.status", ComparisonOp.EQ, "active", r2_pre),
                    StateCondition("C-once", "Order.status", ComparisonOp.NEQ, "cancelled", r2_con),
                ),
                mutations=(
                    StateMutation("M-can", "Order.status", MutationOp.SET, r2_out, operand="cancelled"),
                    StateMutation("M-inc", "Product.inventory", MutationOp.INCREMENT, r2_out, operand=1),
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
    setup = InitialStateSetup(
        setup_id="init-1",
        initial_values=(
            InitialValueSpec("Product.inventory", 1, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="seed-1"),
        ),
    )
    return spec, model, setup


class TestScenarioGenerator(unittest.TestCase):
    """Tests for deterministic, bounded, authority-safe scenario generation."""

    def test_deterministic_proven_chains_and_boundary_without_invented_assertions(self) -> None:
        spec, model, setup = _build_order_inventory_fixture()
        graph = build_dependency_graph(model, spec=spec, initial_setup=setup)

        res1 = generate_scenarios(model, graph, spec=spec, initial_setup=setup)
        res2 = generate_scenarios(model, graph, spec=spec, initial_setup=setup)
        self.assertEqual(res1, res2)
        self.assertTrue(res1.is_valid)
        self.assertFalse(res1.truncated)
        self.assertEqual(res1.diagnostic_scenarios, ())

        chains = [
            s
            for s in res1.scenarios
            if s.category is ScenarioCategory.CROSS_FEATURE
        ]
        self.assertTrue(
            any(tuple(st.transition_id for st in s.steps) == ("T-buy", "T-cancel") for s in chains)
        )
        # Boundary scenario repeats T-buy until inventory=0 causes FALSE on 2nd T-buy
        boundaries = [s for s in res1.scenarios if s.category is ScenarioCategory.BOUNDARY]
        self.assertEqual(len(boundaries), 1)
        b_steps = boundaries[0].steps
        self.assertEqual(tuple(st.transition_id for st in b_steps), ("T-buy", "T-buy"))
        self.assertEqual(b_steps[0].precondition_eval, TriBool.TRUE)
        self.assertEqual(b_steps[1].precondition_eval, TriBool.FALSE)
        # No invented assertions on the FALSE precondition step
        self.assertEqual(b_steps[1].expected_checks, ())

    def test_structural_and_unresolved_links_do_not_produce_proven_chains(self) -> None:
        spec, model, setup = _build_order_inventory_fixture()
        # Replace PROVEN_ENABLING edge with STRUCTURAL_VARIABLE_LINK and UNRESOLVED_RELATIONSHIP
        structural_only = DependencyGraphResult(
            edges=(
                TypedDependencyEdge(
                    FeatureDependency(
                        "DEP-struct",
                        "T-buy",
                        "T-cancel",
                        "Order.status",
                        DependencyKind.PRECONDITION_STATE,
                        (_ref("REQ-001", "expected_outcomes[0]"), _ref("REQ-002", "preconditions[0]")),
                    ),
                    DependencyStrength.STRUCTURAL_VARIABLE_LINK,
                ),
                TypedDependencyEdge(
                    FeatureDependency(
                        "DEP-unres",
                        "T-cancel",
                        "T-buy",
                        "Product.inventory",
                        DependencyKind.PRECONDITION_STATE,
                        (_ref("REQ-002", "expected_outcomes[0]"), _ref("REQ-001", "preconditions[0]")),
                    ),
                    DependencyStrength.UNRESOLVED_RELATIONSHIP,
                ),
            ),
            is_valid=True,
        )
        res = generate_scenarios(model, structural_only, spec=spec, initial_setup=setup)
        self.assertFalse(any(s.category is ScenarioCategory.CROSS_FEATURE for s in res.scenarios))

    def test_symmetric_invariant_pair_without_proven_order_stays_diagnostic(self) -> None:
        spec, model, setup = _build_order_inventory_fixture()
        sym_only_graph = DependencyGraphResult(
            edges=(),
            invariant_pairs=(
                InvariantInteractionPair(
                    "PAIR-1",
                    "T-buy",
                    "T-cancel",
                    "Product.inventory",
                    "INV-1",
                    (_ref("REQ-001", "invariants[0]"),),
                ),
            ),
            is_valid=True,
        )
        res_auth = generate_scenarios(
            model, sym_only_graph, spec=spec, initial_setup=setup, include_diagnostic=False
        )
        self.assertEqual(res_auth.diagnostic_scenarios, ())
        self.assertIn("SYMMETRIC_PAIR_NO_PROVEN_ORDER", {i.code for i in res_auth.issues})
        self.assertFalse(any(s.category is ScenarioCategory.TRANSITION_PAIR for s in res_auth.scenarios))

        res_diag = generate_scenarios(
            model, sym_only_graph, spec=spec, initial_setup=setup, include_diagnostic=True
        )
        self.assertTrue(
            any(
                s.category is ScenarioCategory.TRANSITION_PAIR and not s.authoritative
                for s in res_diag.diagnostic_scenarios
            )
        )

    def test_cycles_graph_depth_per_requirement_and_global_limits(self) -> None:
        # 3-transition cycle: T-1 -> T-2 -> T-3 -> T-1
        r1 = _ref("REQ-001", "action")
        r2 = _ref("REQ-002", "action")
        r3 = _ref("REQ-003", "action")
        model = StateModel(
            model_id="SM-cyc",
            spec_id="spec-cyc",
            entities=(StateEntity("E-x", "Item", (r1,)),),
            variables=(
                StateVariable("X.a", "Item", "a", StateVarType.BOOLEAN, (r1,)),
                StateVariable("X.b", "Item", "b", StateVarType.BOOLEAN, (r2,)),
                StateVariable("X.c", "Item", "c", StateVarType.BOOLEAN, (r3,)),
            ),
            transitions=(
                StateTransition("T-1", "One", "Item", r1, mutations=(StateMutation("M1", "X.a", MutationOp.SET, r1, operand=True),)),
                StateTransition("T-2", "Two", "Item", r2, preconditions=(StateCondition("C1", "X.a", ComparisonOp.EQ, True, r2),), mutations=(StateMutation("M2", "X.b", MutationOp.SET, r2, operand=True),)),
                StateTransition("T-3", "Three", "Item", r3, preconditions=(StateCondition("C2", "X.b", ComparisonOp.EQ, True, r3),), mutations=(StateMutation("M3", "X.c", MutationOp.SET, r3, operand=True),)),
            ),
        )
        cyc_graph = DependencyGraphResult(
            edges=(
                TypedDependencyEdge(FeatureDependency("D1", "T-1", "T-2", "X.a", DependencyKind.PRECONDITION_STATE, (r1, r2)), DependencyStrength.PROVEN_ENABLING),
                TypedDependencyEdge(FeatureDependency("D2", "T-2", "T-3", "X.b", DependencyKind.PRECONDITION_STATE, (r2, r3)), DependencyStrength.PROVEN_ENABLING),
                TypedDependencyEdge(FeatureDependency("D3", "T-3", "T-1", "X.c", DependencyKind.PRECONDITION_STATE, (r3, r1)), DependencyStrength.PROVEN_ENABLING),
            ),
            is_valid=True,
        )
        res_depth = generate_scenarios(
            model,
            cyc_graph,
            limits=StateFlowLimits(max_graph_depth=1, max_variants_per_requirement=10, max_scenarios=10),
        )
        # max_graph_depth=1 limits chains to length 2 (1 edge)
        self.assertTrue(all(len(s.steps) <= 2 for s in res_depth.scenarios))

        res_cycle = generate_scenarios(
            model,
            cyc_graph,
            limits=StateFlowLimits(max_graph_depth=5, max_variants_per_requirement=20, max_scenarios=20),
        )
        self.assertIn("DEPENDENCY_CYCLE_STOPPED", {i.code for i in res_cycle.issues})

        # Per-requirement and global scenario truncation
        res_lim = generate_scenarios(
            model,
            cyc_graph,
            limits=StateFlowLimits(max_variants_per_requirement=2, max_scenarios=1),
        )
        self.assertTrue(res_lim.truncated)
        self.assertEqual(len(res_lim.scenarios), 1)
        codes = {i.code for i in res_lim.issues}
        self.assertIn("REQUIREMENT_VARIANT_LIMIT_EXCEEDED", codes)
        self.assertIn("SCENARIO_LIMIT_EXCEEDED", codes)

    def test_skeleton_and_invalid_inputs(self) -> None:
        digest = hashlib.sha256(b"skel").hexdigest()
        req = AtomicRequirement(
            "REQ-001",
            "Create item",
            _claim("User"),
            (),
            _claim("Create item"),
            (_claim("Returns 201"),),
            (),
            (),
            _span("Create item"),
            RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-skel", digest, digest, (req,))
        skel = build_state_model(spec).model
        assert skel is not None
        empty_graph = build_dependency_graph(skel, spec=spec)

        res_default = generate_scenarios(skel, empty_graph, spec=spec, include_diagnostic=False)
        self.assertEqual(res_default.scenarios, ())
        self.assertEqual(res_default.diagnostic_scenarios, ())
        self.assertIn("SKELETON_MODEL_NO_TYPED_STATE", {i.code for i in res_default.issues})

        res_diag = generate_scenarios(skel, empty_graph, spec=spec, include_diagnostic=True)
        self.assertEqual(res_diag.scenarios, ())
        self.assertEqual(len(res_diag.diagnostic_scenarios), 1)
        self.assertFalse(res_diag.diagnostic_scenarios[0].authoritative)

        # Invalid graph rejected
        bad_graph = DependencyGraphResult(
            edges=(
                TypedDependencyEdge(
                    FeatureDependency("D-bad", "T-missing", "T-REQ-001", "V", DependencyKind.PRECONDITION_STATE, (_ref(),)),
                    DependencyStrength.PROVEN_ENABLING,
                ),
            ),
            is_valid=True,
        )
        res_bad = generate_scenarios(skel, bad_graph)
        self.assertFalse(res_bad.is_valid)
        self.assertIn("INVALID_DEPENDENCY_GRAPH", {i.code for i in res_bad.issues})

    def test_authority_separation_and_non_authoritative_claims_not_promoted(self) -> None:
        digest = hashlib.sha256(b"auth-sep").hexdigest()
        req = AtomicRequirement(
            requirement_id="REQ-001",
            title="Update item",
            actor=_claim("User"),
            preconditions=(),
            action=_claim("Update item"),
            expected_outcomes=(
                _claim("Item updated in database"),
                _claim("Audit log created", ProvenanceKind.INFERRED),
                _claim("Conflicting status", ProvenanceKind.CONFLICTING),
            ),
            constraints=(),
            invariants=(),
            source_span=_span("Update item"),
            status=RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-auth", digest, digest, (req,))
        r_act = _ref("REQ-001", "action")
        r_out_inf = _ref("REQ-001", "expected_outcomes[1]", ProvenanceKind.INFERRED)
        r_conf = _ref("REQ-001", "expected_outcomes[2]", ProvenanceKind.CONFLICTING)
        model = StateModel(
            model_id="SM-auth",
            spec_id="spec-auth",
            entities=(StateEntity("E-item", "Item", (r_act,)),),
            variables=(StateVariable("Item.state", "Item", "state", StateVarType.STRING, (r_act,)),),
            transitions=(
                StateTransition(
                    "T-upd",
                    "Update",
                    "Item",
                    r_act,
                    mutations=(StateMutation("M-1", "Item.state", MutationOp.SET, r_out_inf, operand="done"),),
                    expected_observations=(
                        ObservationExpectation(AssertionKind.BODY_CONTAINS, source_claim=r_out_inf, expected="audit"),
                        ObservationExpectation(AssertionKind.BODY_CONTAINS, source_claim=r_conf, expected="conflict"),
                        ObservationExpectation(AssertionKind.HTTP_STATUS, source_claim=None, expected=200),
                    ),
                ),
            ),
        )
        graph = build_dependency_graph(model, spec=spec)
        res = generate_scenarios(model, graph, spec=spec, include_diagnostic=True)
        self.assertTrue(res.is_valid)
        # Non-authoritative mutation keeps scenario out of authoritative scenarios
        self.assertEqual(res.scenarios, ())
        self.assertEqual(len(res.diagnostic_scenarios), 1)
        diag = res.diagnostic_scenarios[0]
        self.assertFalse(diag.authoritative)
        # Natural-language outcome ("Item updated in database") and non-authoritative observations
        # are never promoted to expected_checks.
        self.assertEqual(diag.steps[0].expected_checks, ())

    def test_diagnostic_isolation_and_repeated_action_no_assumed_idempotency(self) -> None:
        digest = hashlib.sha256(b"rep-idem").hexdigest()
        req = AtomicRequirement(
            requirement_id="REQ-001",
            title="Submit form",
            actor=_claim("User"),
            preconditions=(),
            action=_claim("Submit form"),
            expected_outcomes=(_claim("Submission accepted"),),
            constraints=(_claim("Repeated submission behaviour is constrained"),),
            invariants=(),
            source_span=_span("Submit form"),
            status=RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-rep", digest, digest, (req,))
        r_act = _ref("REQ-001", "action")
        r_out = _ref("REQ-001", "expected_outcomes[0]")
        r_con = _ref("REQ-001", "constraints[0]")
        model = StateModel(
            model_id="SM-rep",
            spec_id="spec-rep",
            entities=(StateEntity("E-sub", "Submission", (r_act,)),),
            variables=(StateVariable("Submission.done", "Submission", "done", StateVarType.BOOLEAN, (r_act,)),),
            transitions=(
                StateTransition(
                    "T-sub",
                    "Submit",
                    "Submission",
                    r_act,
                    expected_statuses=(),
                    expected_observations=(
                        ObservationExpectation(
                            AssertionKind.JSON_FIELD_EQUALS,
                            source_claim=r_out,
                            json_path="accepted",
                            expected=True,
                        ),
                        ObservationExpectation(
                            AssertionKind.HTTP_STATUS,
                            source_claim=r_con,
                            expected=200,
                        ),
                    ),
                ),
            ),
        )
        graph = build_dependency_graph(model, spec=spec)
        res_no_diag = generate_scenarios(model, graph, spec=spec, include_diagnostic=False)
        self.assertEqual(res_no_diag.diagnostic_scenarios, ())

        rep = [s for s in res_no_diag.scenarios if s.category is ScenarioCategory.REPEATED_ACTION]
        self.assertEqual(len(rep), 1)
        # Step 0 has both explicit outcome + constraint checks; Step 1 does NOT inherit generic expected_outcomes[0]
        self.assertEqual(len(rep[0].steps[0].expected_checks), 2)
        self.assertEqual(len(rep[0].steps[1].expected_checks), 1)
        self.assertEqual(rep[0].steps[1].expected_checks[0].source_claim, r_con)

    def test_boundary_no_invented_defaults_and_limits_of_one(self) -> None:
        spec, model, setup = _build_order_inventory_fixture()
        graph_no_setup = build_dependency_graph(model, spec=spec, initial_setup=None)
        res_no_setup = generate_scenarios(model, graph_no_setup, spec=spec, initial_setup=None)
        # Without explicit initial_setup, no numeric defaults are invented for boundary scenarios
        self.assertFalse(any(s.category is ScenarioCategory.BOUNDARY for s in res_no_setup.scenarios))

        # Limits of 1 behave deterministically with accurate truncation
        setup_both_auth = InitialStateSetup(
            setup_id="init-both",
            initial_values=(
                InitialValueSpec("Product.inventory", 1, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="seed-1"),
                InitialValueSpec("Order.status", "active", InitialValueSourceKind.SETUP_FIXTURE, fixture_id="seed-2"),
            ),
        )
        graph = build_dependency_graph(model, spec=spec, initial_setup=setup_both_auth)
        res_one = generate_scenarios(
            model,
            graph,
            spec=spec,
            initial_setup=setup_both_auth,
            limits=StateFlowLimits(
                max_transitions_per_scenario=2,
                max_graph_depth=1,
                max_variants_per_requirement=1,
                max_scenarios=1,
            ),
        )
        self.assertTrue(res_one.is_valid)
        self.assertTrue(res_one.truncated)
        self.assertEqual(len(res_one.scenarios), 1)
        codes = {i.code for i in res_one.issues}
        self.assertIn("REQUIREMENT_VARIANT_LIMIT_EXCEEDED", codes)
        self.assertIn("SCENARIO_LIMIT_EXCEEDED", codes)

    def test_input_immutability_and_dangling_graph_refs(self) -> None:
        import copy

        spec, model, setup = _build_order_inventory_fixture()
        graph = build_dependency_graph(model, spec=spec, initial_setup=setup)
        limits = StateFlowLimits()

        snap_model = copy.deepcopy(model)
        snap_graph = DependencyGraphResult(
            edges=graph.edges,
            invariant_pairs=graph.invariant_pairs,
            adjacency=dict(graph.adjacency),
            issues=graph.issues,
            is_valid=graph.is_valid,
            truncated=graph.truncated,
        )
        snap_spec = copy.deepcopy(spec)
        snap_setup = copy.deepcopy(setup)
        snap_limits = copy.deepcopy(limits)

        _ = generate_scenarios(model, graph, spec=spec, initial_setup=setup, limits=limits, include_diagnostic=True)
        self.assertEqual(model, snap_model)
        self.assertEqual(graph, snap_graph)
        self.assertEqual(spec, snap_spec)
        self.assertEqual(setup, snap_setup)
        self.assertEqual(limits, snap_limits)

        # Dangling shared_var_id and invariant_id must be rejected
        bad_var_graph = DependencyGraphResult(
            edges=(
                TypedDependencyEdge(
                    FeatureDependency(
                        "D-bad-var",
                        "T-buy",
                        "T-cancel",
                        "Missing.var",
                        DependencyKind.PRECONDITION_STATE,
                        (_ref("REQ-001", "action"),),
                    ),
                    DependencyStrength.PROVEN_ENABLING,
                ),
            ),
            invariant_pairs=(
                InvariantInteractionPair(
                    "P-bad-inv",
                    "T-buy",
                    "T-cancel",
                    "Product.inventory",
                    "INV-missing",
                    (_ref("REQ-001", "invariants[0]"),),
                ),
            ),
            is_valid=True,
        )
        res_bad = generate_scenarios(model, bad_var_graph, spec=spec, initial_setup=setup)
        self.assertFalse(res_bad.is_valid)
        self.assertEqual(
            sum(1 for i in res_bad.issues if i.code == "INVALID_DEPENDENCY_GRAPH"),
            2,
        )

    def test_stateless_authoritative_single_step_conditions(self) -> None:
        from featureguard.stateflow.models import ExpectedStatusSpec

        digest = hashlib.sha256(b"stateless-gen").hexdigest()
        req = AtomicRequirement(
            requirement_id="REQ-001",
            title="Health and origin check",
            actor=_claim("Client"),
            preconditions=(),
            action=_claim("GET /api/health"),
            expected_outcomes=(
                _claim("returns 200"),
                _claim("inferred 418", ProvenanceKind.INFERRED),
            ),
            constraints=(),
            invariants=(),
            source_span=_span("GET /api/health"),
            status=RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-stateless", digest, digest, (req,))
        r_act_auth = _ref("REQ-001", "action")
        r_act_inf = _ref("REQ-001", "expected_outcomes[1]", ProvenanceKind.INFERRED)
        r_out_auth = _ref("REQ-001", "expected_outcomes[0]")
        r_out_inf = _ref("REQ-001", "expected_outcomes[1]", ProvenanceKind.INFERRED)

        # Eligible stateless transition (satisfies a, b, c)
        t_ok = StateTransition(
            transition_id="T-ok",
            name="Health OK",
            entity_name=None,
            action_claim=r_act_auth,
            expected_statuses=(ExpectedStatusSpec(200, r_out_auth),),
        )
        # Missing (a): no expected status
        t_no_status = StateTransition(
            transition_id="T-no-status",
            name="No status",
            entity_name=None,
            action_claim=r_act_auth,
        )
        # Missing (a): non-authoritative expected status
        t_inf_status = StateTransition(
            transition_id="T-inf-status",
            name="Inferred status",
            entity_name=None,
            action_claim=r_act_auth,
            expected_statuses=(ExpectedStatusSpec(418, r_out_inf),),
        )
        # Missing (b): non-authoritative action claim
        t_inf_action = StateTransition(
            transition_id="T-inf-action",
            name="Inferred action",
            entity_name=None,
            action_claim=r_act_inf,
            expected_statuses=(ExpectedStatusSpec(200, r_out_auth),),
        )
        # Missing (c): precondition / mutation / lifecycle_effect / postcondition
        # Use a separate model with no variables: precondition/postcondition referencing an entity/var
        # are rejected by validate_state_model if var doesn't exist, so check lifecycle_effect directly
        # (lifecycle_effect only needs entity_name) and check helper directly for pre/mut/post.
        t_lifecycle = StateTransition(
            transition_id="T-lifecycle",
            name="Has lifecycle",
            entity_name="Health",
            action_claim=r_act_auth,
            lifecycle_effect=EntityLifecycleEffect("Health", EntityLifecycleOp.CREATE, r_act_auth),
            expected_statuses=(ExpectedStatusSpec(200, r_out_auth),),
        )

        model = StateModel(
            model_id="SM-stateless",
            spec_id="spec-stateless",
            entities=(StateEntity("E-health", "Health", (r_act_auth,)),),
            variables=(),
            transitions=(t_ok, t_no_status, t_inf_status, t_inf_action, t_lifecycle),
        )
        graph = build_dependency_graph(model, spec=spec)
        res = generate_scenarios(model, graph, spec=spec)
        self.assertTrue(res.is_valid)
        self.assertEqual(len(res.scenarios), 1)
        scn = res.scenarios[0]
        self.assertTrue(scn.authoritative)
        self.assertEqual(scn.category, ScenarioCategory.HAPPY_PATH)
        self.assertEqual(len(scn.steps), 1)
        self.assertEqual(scn.steps[0].transition_id, "T-ok")
        self.assertTrue(scn.steps[0].authoritative)

        # Also directly verify condition (c) rejects precondition, mutation, and postcondition
        from featureguard.stateflow.generator import is_authoritative_stateless_transition

        dummy_cond = StateCondition("C-1", "Health.up", ComparisonOp.EQ, True, r_act_auth)
        dummy_mut = StateMutation("M-1", "Health.up", MutationOp.SET, r_act_auth, operand=True)
        self.assertTrue(is_authoritative_stateless_transition(t_ok))
        self.assertFalse(
            is_authoritative_stateless_transition(
                StateTransition(
                    "T-pre", "Pre", None, r_act_auth,
                    preconditions=(dummy_cond,),
                    expected_statuses=(ExpectedStatusSpec(200, r_out_auth),),
                )
            )
        )
        self.assertFalse(
            is_authoritative_stateless_transition(
                StateTransition(
                    "T-mut", "Mut", None, r_act_auth,
                    mutations=(dummy_mut,),
                    expected_statuses=(ExpectedStatusSpec(200, r_out_auth),),
                )
            )
        )
        self.assertFalse(
            is_authoritative_stateless_transition(
                StateTransition(
                    "T-post", "Post", None, r_act_auth,
                    postconditions=(dummy_cond,),
                    expected_statuses=(ExpectedStatusSpec(200, r_out_auth),),
                )
            )
        )


if __name__ == "__main__":
    unittest.main()
