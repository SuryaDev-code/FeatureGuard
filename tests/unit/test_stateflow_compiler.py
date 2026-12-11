"""Unit tests for M6.6B deterministic StateFlow scenario compiler."""

import copy
import hashlib
import unittest

from featureguard.oracle.models import AssertionKind
from featureguard.oracle.validator import validate_oracle_mapping
from featureguard.requirements.models import (
    AtomicRequirement,
    ClarificationRecord,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.runner.variables import extract_variables, substitute_body, substitute_path
from featureguard.stateflow import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    ComparisonOp,
    EntityLifecycleEffect,
    EntityLifecycleOp,
    ExecutionCompilationStatus,
    ExpectedStatusSpec,
    InitialStateSetup,
    InitialValueSourceKind,
    InitialValueSpec,
    MutationOp,
    ObservationExpectation,
    OracleCompilationStatus,
    ScenarioCategory,
    ScenarioStep,
    SetupStepBinding,
    StateCondition,
    StateEntity,
    StateFlowLimits,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    StateVarType,
    TriBool,
    ValidatedScenario,
    compile_scenario,
    compile_scenarios,
)


def _span(text: str = "excerpt") -> SourceSpan:
    return SourceSpan(0, len(text), 1, 1, text)


def _claim(
    text: str,
    prov: ProvenanceKind = ProvenanceKind.EXPLICIT,
    clar_id: str | None = None,
) -> ProvenancedClaim:
    return ProvenancedClaim(
        text,
        prov,
        _span(text) if prov is ProvenanceKind.EXPLICIT else None,
        clarification_id=clar_id,
    )


def _ref(
    req_id: str = "REQ-001",
    ref: str = "action",
    prov: ProvenanceKind = ProvenanceKind.EXPLICIT,
    clar_id: str | None = None,
) -> ClaimSourceRef:
    return ClaimSourceRef(req_id, ref, prov, clarification_id=clar_id)


def _build_two_req_fixture(
    *,
    buy_status_prov: ProvenanceKind = ProvenanceKind.EXPLICIT,
    buy_status_clar_id: str | None = None,
    include_second_outcome: bool = False,
) -> tuple[ExpectedBehaviourSpec, StateModel, ValidatedScenario, dict[str, ActionBinding], InitialStateSetup]:
    digest = hashlib.sha256(b"compiler-spec").hexdigest()
    req1_outcomes = [
        _claim("Returns 201 with order id", buy_status_prov, buy_status_clar_id),
    ]
    if include_second_outcome:
        req1_outcomes.append(_claim("Receipt email is queued", ProvenanceKind.EXPLICIT))

    req1 = AtomicRequirement(
        requirement_id="REQ-001",
        title="Create order",
        actor=_claim("Customer"),
        preconditions=(_claim("Product inventory >= 1"),),
        action=_claim("Create order"),
        expected_outcomes=tuple(req1_outcomes),
        constraints=(),
        invariants=(),
        source_span=_span("Create order"),
        status=RequirementStatus.CLEAR,
    )
    req2 = AtomicRequirement(
        requirement_id="REQ-002",
        title="Cancel order",
        actor=_claim("Customer"),
        preconditions=(_claim("Order is active"),),
        action=_claim("Cancel order"),
        expected_outcomes=(_claim("Order status becomes cancelled"),),
        constraints=(_claim("Order can only be cancelled once"),),
        invariants=(),
        source_span=_span("Cancel order"),
        status=RequirementStatus.CLEAR,
    )
    clar_recs = (
        (
            ClarificationRecord(
                buy_status_clar_id,
                "REQ-001",
                "What HTTP status?",
                "201",
            ),
        )
        if buy_status_clar_id is not None
        else ()
    )
    spec = ExpectedBehaviourSpec(
        "spec-cmp", digest, digest, (req1, req2), clarifications_applied=clar_recs
    )

    r1_act = _ref("REQ-001", "action")
    r1_pre = _ref("REQ-001", "preconditions[0]")
    r1_out0 = _ref("REQ-001", "expected_outcomes[0]", buy_status_prov, buy_status_clar_id)
    r2_act = _ref("REQ-002", "action")
    r2_pre = _ref("REQ-002", "preconditions[0]")
    r2_out0 = _ref("REQ-002", "expected_outcomes[0]")
    r2_con0 = _ref("REQ-002", "constraints[0]")

    obs_buy = ObservationExpectation(
        AssertionKind.JSON_FIELD_EXISTS,
        source_claim=r1_out0,
        json_path="id",
    )
    obs_cancel = ObservationExpectation(
        AssertionKind.JSON_FIELD_EQUALS,
        source_claim=r2_out0,
        json_path="status",
        expected="cancelled",
    )

    model = StateModel(
        model_id="SM-cmp",
        spec_id="spec-cmp",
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
        ),
        transitions=(
            StateTransition(
                transition_id="T-buy",
                name="Create order",
                entity_name="Order",
                action_claim=r1_act,
                preconditions=(StateCondition("C-inv", "Product.inventory", ComparisonOp.GTE, 1, r1_pre),),
                mutations=(
                    StateMutation("M-dec", "Product.inventory", MutationOp.DECREMENT, r1_act, operand=1),
                    StateMutation("M-stat", "Order.status", MutationOp.SET, r1_act, operand="active"),
                ),
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.CREATE, r1_act),
                expected_statuses=(ExpectedStatusSpec(201, r1_out0),),
                expected_observations=(obs_buy,),
            ),
            StateTransition(
                transition_id="T-cancel",
                name="Cancel order",
                entity_name="Order",
                action_claim=r2_act,
                preconditions=(
                    StateCondition("C-stat", "Order.status", ComparisonOp.EQ, "active", r2_pre),
                    StateCondition("C-once", "Order.status", ComparisonOp.NEQ, "cancelled", r2_con0),
                ),
                mutations=(StateMutation("M-can", "Order.status", MutationOp.SET, r2_out0, operand="cancelled"),),
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.DELETE, r2_act),
                expected_observations=(obs_cancel,),
            ),
        ),
    )

    scenario = ValidatedScenario(
        scenario_id="SCN-buy-cancel",
        steps=(
            ScenarioStep(0, "T-buy", TriBool.TRUE, (obs_buy,), authoritative=True),
            ScenarioStep(1, "T-cancel", TriBool.TRUE, (obs_cancel,), authoritative=True),
        ),
        category=ScenarioCategory.CROSS_FEATURE,
        authoritative=True,
        priority=130,
        covered_transition_ids=("T-buy", "T-cancel"),
    )

    bindings = {
        "T-buy": ActionBinding(
            transition_id="T-buy",
            method="POST",
            path_template="/orders",
            query_params={"mode": "instant", "tag": "{{item_tag}}"},
            body_template={"product_id": 1, "meta": [{"note": "buy"}]},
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

    setup = InitialStateSetup(
        setup_id="setup-1",
        initial_values=(
            InitialValueSpec("Product.inventory", 2, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="seed"),
        ),
        setup_steps=(
            SetupStepBinding(
                setup_step_id="seed-item",
                method="POST",
                path="/items",
                body={"name": "widget"},
                extract_vars={"item_tag": "tag"},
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
    return spec, model, scenario, bindings, setup


class TestStateFlowCompiler(unittest.TestCase):
    """Tests for M6.6B deterministic execution and Oracle compilation."""

    def test_approved_bindings_setup_auth_query_body_and_var_flow(self) -> None:
        spec, model, scenario, bindings, setup = _build_two_req_fixture()

        # Default setup_authorized=False blocks execution compilation when setup_steps exist
        blocked = compile_scenario(scenario, model, spec, bindings, initial_setup=setup)
        self.assertEqual(blocked.execution.status, ExecutionCompilationStatus.BLOCKED_UNAPPROVED_SETUP)
        self.assertIsNone(blocked.execution.sequence)

        # Explicit setup_authorized=True succeeds
        res1 = compile_scenario(
            scenario, model, spec, bindings, initial_setup=setup, setup_authorized=True
        )
        res2 = compile_scenario(
            scenario, model, spec, bindings, initial_setup=setup, setup_authorized=True
        )
        self.assertEqual(res1, res2)
        self.assertEqual(res1.execution.status, ExecutionCompilationStatus.READY)
        self.assertEqual(res1.oracle.status, OracleCompilationStatus.PARTIAL_NON_EVALUABLE)

        seq = res1.execution.sequence
        assert seq is not None
        self.assertEqual(len(seq.steps), 3)
        self.assertTrue(seq.steps[0].step_id.startswith("STEP-SETUP-00-"))
        self.assertEqual(seq.steps[0].expected_status, 201)
        self.assertEqual(seq.steps[1].path, "/orders?mode=instant&tag={{item_tag}}")
        self.assertEqual(seq.steps[1].expected_status, 201)
        # Frozen body converted to plain dict/list compatible with M2 substitute_body
        self.assertIsInstance(seq.steps[1].body, dict)
        self.assertIsInstance(seq.steps[1].body["meta"], list)
        substituted_body = substitute_body(seq.steps[1].body, {"item_tag": "fast"})
        self.assertEqual(substituted_body, {"product_id": 1, "meta": [{"note": "buy"}]})
        substituted_path = substitute_path(seq.steps[1].path, {"item_tag": "fast"})
        self.assertEqual(substituted_path, "/orders?mode=instant&tag=fast")
        extracted = extract_variables(seq.steps[1].extract_vars, {"id": "ord-99"})
        self.assertEqual(extracted, {"order_id": "ord-99"})
        self.assertEqual(
            substitute_path(seq.steps[2].path, extracted),
            "/orders/ord-99/cancel",
        )
        # Step 2 (T-cancel) has no authoritative expected status -> 200 runner placeholder + diagnostic
        self.assertEqual(seq.steps[2].expected_status, 200)
        self.assertIn(
            "RUNNER_DEFAULT_STATUS_PLACEHOLDER",
            {d.code for d in res1.execution.diagnostics},
        )
        # Step 2 has no HTTP_STATUS Oracle assertion for the 200 placeholder
        assert res1.oracle.mapping is not None
        req2_binding = next(b for b in res1.oracle.mapping.bindings if b.requirement_id == "REQ-002")
        self.assertFalse(
            any(a.kind is AssertionKind.HTTP_STATUS for a in req2_binding.target_assertions)
        )
        # Validate with M4 validator
        validate_oracle_mapping(res1.oracle.mapping, spec, {seq.sequence_id: seq})

    def test_binding_approval_missing_and_non_authoritative_scenario_blocked(self) -> None:
        spec, model, scenario, bindings, _ = _build_two_req_fixture()

        # Pending binding
        pending = dict(bindings)
        pending["T-cancel"] = ActionBinding(
            "T-cancel",
            "POST",
            "/orders/{{order_id}}/cancel",
            approval_status=BindingApprovalStatus.PENDING_APPROVAL,
        )
        res_pend = compile_scenario(scenario, model, spec, pending)
        self.assertEqual(res_pend.execution.status, ExecutionCompilationStatus.BLOCKED_UNAPPROVED_BINDING)
        self.assertIsNone(res_pend.execution.sequence)

        # Rejected binding
        rejected = dict(bindings)
        rejected["T-cancel"] = ActionBinding(
            "T-cancel",
            "POST",
            "/orders/{{order_id}}/cancel",
            approval_status=BindingApprovalStatus.REJECTED,
        )
        res_rej = compile_scenario(scenario, model, spec, rejected)
        self.assertEqual(res_rej.execution.status, ExecutionCompilationStatus.BLOCKED_UNAPPROVED_BINDING)

        # Missing binding
        res_miss = compile_scenario(scenario, model, spec, {"T-buy": bindings["T-buy"]})
        self.assertEqual(res_miss.execution.status, ExecutionCompilationStatus.BLOCKED_MISSING_BINDING)

        # Non-authoritative scenario
        diag_scn = ValidatedScenario(
            scenario_id="SCN-diag",
            steps=(ScenarioStep(0, "T-buy", TriBool.UNKNOWN, authoritative=False),),
            category=ScenarioCategory.HAPPY_PATH,
            authoritative=False,
            priority=10,
        )
        res_diag = compile_scenario(diag_scn, model, spec, bindings)
        self.assertEqual(res_diag.execution.status, ExecutionCompilationStatus.BLOCKED_NON_AUTHORITATIVE_SCENARIO)
        self.assertEqual(res_diag.oracle.status, OracleCompilationStatus.BLOCKED_NON_AUTHORITATIVE_SCENARIO)

    def test_variable_flow_missing_and_out_of_order_blocked(self) -> None:
        spec, model, scenario, bindings, _ = _build_two_req_fixture()
        # Missing variable: T-buy no longer extracts order_id, and remove item_tag query param
        no_extract = {
            "T-buy": ActionBinding(
                "T-buy", "POST", "/orders", approval_status=BindingApprovalStatus.APPROVED
            ),
            "T-cancel": bindings["T-cancel"],
        }
        res_missing_var = compile_scenario(scenario, model, spec, no_extract)
        self.assertEqual(res_missing_var.execution.status, ExecutionCompilationStatus.BLOCKED_UNRESOLVED_VARIABLE)

        # Out-of-order variable: T-buy references {{later_var}} extracted by T-cancel
        out_of_order = {
            "T-buy": ActionBinding(
                "T-buy",
                "POST",
                "/orders",
                headers={"X-Ref": "{{later_var}}"},
                extract_vars={"order_id": "id"},
                approval_status=BindingApprovalStatus.APPROVED,
            ),
            "T-cancel": ActionBinding(
                "T-cancel",
                "POST",
                "/orders/{{order_id}}/cancel",
                extract_vars={"later_var": "status"},
                approval_status=BindingApprovalStatus.APPROVED,
            ),
        }
        res_ooo = compile_scenario(scenario, model, spec, out_of_order)
        self.assertEqual(res_ooo.execution.status, ExecutionCompilationStatus.BLOCKED_UNRESOLVED_VARIABLE)

    def test_oracle_provenance_clarified_inferred_non_evaluable_and_no_invented_setup(self) -> None:
        # 1. Clarified expected status accepted
        spec_cl, model_cl, scn_cl, bindings_cl, _ = _build_two_req_fixture(
            buy_status_prov=ProvenanceKind.CLARIFIED,
            buy_status_clar_id="CLAR-1",
            include_second_outcome=True,
        )
        # Use simple binding without {{item_tag}} since no setup steps
        bindings_cl["T-buy"] = ActionBinding(
            "T-buy",
            "POST",
            "/orders",
            extract_vars={"order_id": "id"},
            approval_status=BindingApprovalStatus.APPROVED,
        )
        res_cl = compile_scenario(scn_cl, model_cl, spec_cl, bindings_cl)
        self.assertEqual(res_cl.oracle.status, OracleCompilationStatus.PARTIAL_NON_EVALUABLE)
        self.assertIn("expected_outcomes[1]", res_cl.oracle.non_evaluable_claim_refs)
        assert res_cl.oracle.mapping is not None
        req1_b = next(b for b in res_cl.oracle.mapping.bindings if b.requirement_id == "REQ-001")
        self.assertTrue(any(a.kind is AssertionKind.HTTP_STATUS and a.expected == 201 for a in req1_b.target_assertions))

        # 2. Inferred expected status rejected from Oracle assertions; natural-language stays non-evaluable
        spec_inf, model_inf, scn_inf, bindings_inf, _ = _build_two_req_fixture(
            buy_status_prov=ProvenanceKind.INFERRED
        )
        bindings_inf["T-buy"] = ActionBinding(
            "T-buy",
            "POST",
            "/orders",
            extract_vars={"order_id": "id"},
            approval_status=BindingApprovalStatus.APPROVED,
        )
        res_inf = compile_scenario(scn_inf, model_inf, spec_inf, bindings_inf)
        assert res_inf.oracle.mapping is not None
        req1_inf = next(b for b in res_inf.oracle.mapping.bindings if b.requirement_id == "REQ-001")
        self.assertFalse(any(a.kind is AssertionKind.HTTP_STATUS for a in req1_inf.target_assertions))
        self.assertEqual(res_inf.execution.sequence.steps[0].expected_status, 200)  # type: ignore[union-attr]

        # 3. Setup step without verification_checks -> execution READY, Oracle BLOCKED_UNVERIFIED_SETUP
        unverified_setup = InitialStateSetup(
            setup_id="setup-unv",
            setup_steps=(SetupStepBinding("seed-1", "POST", "/items"),),
        )
        res_unv = compile_scenario(
            scn_cl,
            model_cl,
            spec_cl,
            bindings_cl,
            initial_setup=unverified_setup,
            setup_authorized=True,
        )
        self.assertEqual(res_unv.execution.status, ExecutionCompilationStatus.READY)
        self.assertEqual(res_unv.oracle.status, OracleCompilationStatus.BLOCKED_UNVERIFIED_SETUP)
        self.assertIsNone(res_unv.oracle.mapping)

    def test_no_authoritative_assertions_repeated_action_bundle_and_immutability(self) -> None:
        digest = hashlib.sha256(b"no-assert").hexdigest()
        req = AtomicRequirement(
            "REQ-001",
            "Cancel order",
            _claim("User"),
            (),
            _claim("Cancel order"),
            (_claim("Order is cancelled"),),
            (_claim("Can only cancel once"),),
            (),
            _span("Cancel order"),
            RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-na", digest, digest, (req,))
        r_act = _ref("REQ-001", "action")
        model = StateModel(
            "SM-na",
            "spec-na",
            transitions=(StateTransition("T-can", "Cancel", None, r_act),),
        )
        rep_scn = ValidatedScenario(
            scenario_id="SCN-rep",
            steps=(
                ScenarioStep(0, "T-can", TriBool.TRUE, (), authoritative=True),
                ScenarioStep(1, "T-can", TriBool.TRUE, (), authoritative=True),
            ),
            category=ScenarioCategory.REPEATED_ACTION,
            authoritative=True,
            priority=100,
            covered_transition_ids=("T-can",),
        )
        bindings = {
            "T-can": ActionBinding(
                "T-can", "POST", "/cancel", approval_status=BindingApprovalStatus.APPROVED
            )
        }
        limits = StateFlowLimits()
        snap_model = copy.deepcopy(model)
        snap_spec = copy.deepcopy(spec)
        snap_scn = copy.deepcopy(rep_scn)

        bundle = compile_scenarios([rep_scn], model, spec, bindings, limits=limits)
        self.assertEqual(model, snap_model)
        self.assertEqual(spec, snap_spec)
        self.assertEqual(rep_scn, snap_scn)

        self.assertTrue(bundle.is_valid)
        self.assertEqual(len(bundle.sequences), 1)
        r0 = bundle.scenario_results[0]
        self.assertEqual(r0.oracle.status, OracleCompilationStatus.NO_AUTHORITATIVE_ASSERTIONS)
        self.assertEqual(
            r0.oracle.non_evaluable_claim_refs,
            ("expected_outcomes[0]", "constraints[0]"),
        )
        assert bundle.combined_oracle_mapping is not None
        validate_oracle_mapping(bundle.combined_oracle_mapping, spec, bundle.sequences)
        self.assertEqual(len(r0.execution.step_links), 2)
        self.assertEqual(r0.execution.step_links[0].step_id, "STEP-00-T-can")
        self.assertEqual(r0.execution.step_links[1].step_id, "STEP-01-T-can")

    def test_repeated_action_followup_status_and_boundary_false_no_invented_rejection(self) -> None:
        digest = hashlib.sha256(b"rep-bnd").hexdigest()
        req = AtomicRequirement(
            "REQ-001",
            "Purchase product",
            _claim("Customer"),
            (_claim("Inventory >= 1"),),
            _claim("Purchase product"),
            (_claim("Returns 201"),),
            (_claim("Repeated call is constrained"),),
            (),
            _span("Purchase product"),
            RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-rb", digest, digest, (req,))
        r_act = _ref("REQ-001", "action")
        r_pre = _ref("REQ-001", "preconditions[0]")
        r_out = _ref("REQ-001", "expected_outcomes[0]")
        r_con = _ref("REQ-001", "constraints[0]")
        obs_con = ObservationExpectation(AssertionKind.HTTP_STATUS, source_claim=r_con, expected=409)
        model = StateModel(
            "SM-rb",
            "spec-rb",
            entities=(StateEntity("E-p", "Product", (r_act,)),),
            variables=(StateVariable("Product.inventory", "Product", "inventory", StateVarType.INTEGER, (r_pre,)),),
            transitions=(
                StateTransition(
                    "T-buy",
                    "Buy",
                    "Product",
                    r_act,
                    preconditions=(StateCondition("C-1", "Product.inventory", ComparisonOp.GTE, 1, r_pre),),
                    mutations=(StateMutation("M-1", "Product.inventory", MutationOp.DECREMENT, r_act, operand=1),),
                    expected_statuses=(ExpectedStatusSpec(201, r_out),),
                ),
            ),
        )
        bindings = {
            "T-buy": ActionBinding("T-buy", "POST", "/buy", approval_status=BindingApprovalStatus.APPROVED)
        }

        # 1. REPEATED_ACTION: Step 0 gets 201 from expected_outcomes[0]; Step 1 does NOT inherit 201
        rep_scn = ValidatedScenario(
            scenario_id="SCN-rep2",
            steps=(
                ScenarioStep(0, "T-buy", TriBool.TRUE, (), authoritative=True),
                ScenarioStep(1, "T-buy", TriBool.TRUE, (obs_con,), authoritative=True),
            ),
            category=ScenarioCategory.REPEATED_ACTION,
            authoritative=True,
            priority=100,
        )
        res_rep = compile_scenario(rep_scn, model, spec, bindings)
        assert res_rep.execution.sequence is not None
        self.assertEqual(res_rep.execution.sequence.steps[0].expected_status, 201)
        self.assertEqual(res_rep.execution.sequence.steps[1].expected_status, 200)
        assert res_rep.oracle.mapping is not None
        step1_assertions = [
            a
            for a in res_rep.oracle.mapping.bindings[0].target_assertions
            if a.step_id == "STEP-01-T-buy"
        ]
        self.assertEqual(len(step1_assertions), 1)
        self.assertEqual(step1_assertions[0].expected, 409)

        # 2. BOUNDARY with FALSE last step: does NOT invent 400 or 409
        bnd_scn = ValidatedScenario(
            scenario_id="SCN-bnd",
            steps=(
                ScenarioStep(0, "T-buy", TriBool.TRUE, (), authoritative=True),
                ScenarioStep(1, "T-buy", TriBool.FALSE, (), authoritative=True),
            ),
            category=ScenarioCategory.BOUNDARY,
            authoritative=True,
            priority=110,
        )
        res_bnd = compile_scenario(bnd_scn, model, spec, bindings)
        assert res_bnd.execution.sequence is not None
        self.assertEqual(res_bnd.execution.sequence.steps[1].expected_status, 200)
        assert res_bnd.oracle.mapping is not None
        self.assertFalse(
            any(a.step_id == "STEP-01-T-buy" for a in res_bnd.oracle.mapping.bindings[0].target_assertions)
        )

        # 3. Duplicate scenario_id in compile_scenarios rejected
        dup_bundle = compile_scenarios([bnd_scn, bnd_scn], model, spec, bindings)
        self.assertFalse(dup_bundle.is_valid)
        self.assertIn("DUPLICATE_SCENARIO_ID", {d.code for d in dup_bundle.diagnostics})


if __name__ == "__main__":
    unittest.main()
