"""Unit tests for deterministic StateModel validation (M6.3)."""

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
    EntityLifecycleEffect,
    EntityLifecycleOp,
    FeatureDependency,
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
    ValidationIssueSeverity,
    validate_state_model,
)


def _claim_ref(
    req_id: str = "REQ-001",
    ref: str = "expected_outcomes[0]",
    prov: ProvenanceKind = ProvenanceKind.EXPLICIT,
) -> ClaimSourceRef:
    return ClaimSourceRef(req_id, ref, prov)


def _span(text: str = "excerpt") -> SourceSpan:
    return SourceSpan(0, len(text), 1, 1, text)


def _m3_spec() -> ExpectedBehaviourSpec:
    digest = hashlib.sha256(b"spec").hexdigest()
    req = AtomicRequirement(
        requirement_id="REQ-001",
        title="Purchase product",
        actor=None,
        preconditions=(
            ProvenancedClaim("Inventory >= 1", ProvenanceKind.EXPLICIT, _span("Inventory >= 1")),
        ),
        action=ProvenancedClaim("Purchase product", ProvenanceKind.EXPLICIT, _span("Purchase product")),
        expected_outcomes=(
            ProvenancedClaim("Inventory decreases", ProvenanceKind.EXPLICIT, _span("Inventory decreases")),
            ProvenancedClaim("Notification sent", ProvenanceKind.INFERRED),
        ),
        constraints=(),
        invariants=(),
        source_span=_span("Purchase product"),
        status=RequirementStatus.CLEAR,
    )
    return ExpectedBehaviourSpec("spec-1", digest, digest, (req,))


def _valid_model() -> StateModel:
    ref_act = _claim_ref("REQ-001", "action")
    ref_pre = _claim_ref("REQ-001", "preconditions[0]")
    ref_out = _claim_ref("REQ-001", "expected_outcomes[0]")
    return StateModel(
        model_id="SM-1",
        spec_id="spec-1",
        entities=(
            StateEntity("E-prod", "Product", (ref_act,)),
            StateEntity("E-order", "Order", (ref_act,)),
        ),
        variables=(
            StateVariable("Product.inventory", "Product", "inventory", StateVarType.INTEGER, (ref_pre,)),
            StateVariable(
                "Order.status",
                "Order",
                "status",
                StateVarType.ENUM,
                (ref_act,),
                allowed_values=("active", "cancelled"),
            ),
            StateVariable("Order.id", "Order", "id", StateVarType.IDENTIFIER, (ref_act,)),
        ),
        transitions=(
            StateTransition(
                transition_id="T-buy",
                name="Purchase",
                entity_name="Product",
                action_claim=ref_act,
                preconditions=(
                    StateCondition("C-1", "Product.inventory", ComparisonOp.GTE, 1, ref_pre),
                ),
                mutations=(
                    StateMutation("M-1", "Product.inventory", MutationOp.DECREMENT, ref_out, operand=1),
                ),
                lifecycle_effect=EntityLifecycleEffect(
                    "Order", EntityLifecycleOp.CREATE, ref_act, id_var_id="Order.id"
                ),
            ),
        ),
        invariants=(
            StateInvariant(
                "INV-1",
                "Inventory >= 0",
                ref_out,
                condition=StateCondition("C-inv", "Product.inventory", ComparisonOp.GTE, 0, ref_out),
            ),
        ),
        dependencies=(
            FeatureDependency(
                "DEP-1", "T-buy", "T-buy", "Product.inventory", DependencyKind.INVARIANT_COUPLED, (ref_out,)
            ),
        ),
    )


class TestStateModelValidator(unittest.TestCase):
    """Tests for structural, type, provenance, conflict, and limit validation."""

    def test_valid_authoritative_model_passes_against_spec(self) -> None:
        res = validate_state_model(_valid_model(), spec=_m3_spec())
        self.assertTrue(res.is_valid)
        self.assertTrue(res.is_fully_authoritative)
        self.assertEqual(res.issues, ())

    def test_duplicate_ids_and_dangling_references_rejected(self) -> None:
        base = _valid_model()
        dup_ent = StateModel(
            model_id="SM-bad",
            spec_id="spec-1",
            entities=(base.entities[0], base.entities[0]),
            variables=base.variables,
            transitions=base.transitions,
        )
        res_dup = validate_state_model(dup_ent)
        self.assertFalse(res_dup.is_valid)
        self.assertIn("DUPLICATE_ID", {i.code for i in res_dup.issues})

        dangling_var = StateModel(
            model_id="SM-bad2",
            spec_id="spec-1",
            entities=(base.entities[0],),
            variables=(base.variables[0],),
            transitions=(
                StateTransition(
                    "T-bad",
                    "Bad",
                    "MissingEntity",
                    _claim_ref("REQ-001", "action"),
                    preconditions=(
                        StateCondition("C-x", "Missing.var", ComparisonOp.EQ, 1, _claim_ref()),
                    ),
                ),
            ),
        )
        res_dang = validate_state_model(dangling_var)
        self.assertFalse(res_dang.is_valid)
        codes = {i.code for i in res_dang.issues}
        self.assertIn("UNKNOWN_ENTITY", codes)
        self.assertIn("UNKNOWN_VARIABLE", codes)

    def test_type_bool_vs_int_enum_and_operator_checks(self) -> None:
        base = _valid_model()
        bad_types = StateModel(
            model_id="SM-types",
            spec_id="spec-1",
            entities=base.entities,
            variables=base.variables,
            transitions=(
                StateTransition(
                    transition_id="T-bad-types",
                    name="Bad types",
                    entity_name="Order",
                    action_claim=_claim_ref("REQ-001", "action"),
                    preconditions=(
                        # bool must not be accepted as INTEGER
                        StateCondition("C-bool", "Product.inventory", ComparisonOp.GTE, True, _claim_ref()),
                        # invalid ENUM value
                        StateCondition("C-enum", "Order.status", ComparisonOp.EQ, "shipped", _claim_ref()),
                        # numeric operator on ENUM
                        StateCondition("C-op", "Order.status", ComparisonOp.GT, "active", _claim_ref()),
                    ),
                    mutations=(
                        # INCREMENT on ENUM invalid
                        StateMutation("M-enum", "Order.status", MutationOp.INCREMENT, _claim_ref(), operand=1),
                    ),
                ),
            ),
        )
        res = validate_state_model(bad_types)
        self.assertFalse(res.is_valid)
        codes = {i.code for i in res.issues}
        self.assertIn("TYPE_INCOMPATIBLE", codes)
        self.assertIn("UNSUPPORTED_OPERATOR", codes)

    def test_conflicting_mutations_and_contradictory_conditions(self) -> None:
        base = _valid_model()
        conflict = StateModel(
            model_id="SM-conf",
            spec_id="spec-1",
            entities=base.entities,
            variables=base.variables,
            transitions=(
                StateTransition(
                    transition_id="T-conf",
                    name="Conflict",
                    entity_name="Order",
                    action_claim=_claim_ref("REQ-001", "action"),
                    preconditions=(
                        StateCondition("C1", "Order.status", ComparisonOp.EQ, "active", _claim_ref()),
                        StateCondition("C2", "Order.status", ComparisonOp.EQ, "cancelled", _claim_ref()),
                    ),
                    mutations=(
                        StateMutation("M1", "Product.inventory", MutationOp.SET, _claim_ref(), operand=0),
                        StateMutation("M2", "Product.inventory", MutationOp.DECREMENT, _claim_ref(), operand=1),
                    ),
                ),
            ),
        )
        res = validate_state_model(conflict)
        self.assertFalse(res.is_valid)
        codes = {i.code for i in res.issues}
        self.assertIn("CONFLICTING_MUTATION", codes)
        self.assertIn("CONTRADICTORY_CONDITION", codes)

    def test_inferred_element_stays_non_authoritative_and_spec_limits_checked(self) -> None:
        base = _valid_model()
        # Explicit action with INFERRED mutation -> structurally valid, NOT fully authoritative
        inferred_mut = StateMutation(
            "M-inf",
            "Product.inventory",
            MutationOp.INCREMENT,
            _claim_ref("REQ-001", "expected_outcomes[1]", ProvenanceKind.INFERRED),
            operand=1,
        )
        tr_inf = StateTransition(
            transition_id="T-inf",
            name="Inferred mut",
            entity_name="Product",
            action_claim=_claim_ref("REQ-001", "action", ProvenanceKind.EXPLICIT),
            mutations=(inferred_mut,),
        )
        model_inf = StateModel(
            model_id="SM-inf",
            spec_id="spec-1",
            entities=base.entities,
            variables=base.variables,
            transitions=(tr_inf,),
        )
        res = validate_state_model(model_inf, spec=_m3_spec())
        self.assertTrue(res.is_valid)
        self.assertFalse(res.is_fully_authoritative)
        self.assertTrue(
            any(
                i.code == "NON_AUTHORITATIVE_ELEMENT" and i.severity is ValidationIssueSeverity.INFO
                for i in res.issues
            )
        )

        # Limits exceeded
        res_lim = validate_state_model(base, limits=StateFlowLimits(max_entities=1))
        self.assertFalse(res_lim.is_valid)
        self.assertIn("LIMIT_EXCEEDED", {i.code for i in res_lim.issues})

    def test_global_invariant_provenance_mismatch_postcondition_conflict_and_json_limits(self) -> None:
        digest = hashlib.sha256(b"spec").hexdigest()
        base = _valid_model()
        spec_with_ginv = ExpectedBehaviourSpec(
            "spec-1",
            digest,
            digest,
            _m3_spec().requirements,
            global_invariants=(
                Invariant(
                    "GINV-1",
                    "Global inferred invariant",
                    ProvenanceKind.INFERRED,
                    EvaluabilityKind.HUMAN_READABLE_ONLY,
                ),
            ),
        )
        # Falsified EXPLICIT claim on global_invariants[0] (actually INFERRED)
        bad_ginv_model = StateModel(
            model_id="SM-ginv",
            spec_id="spec-1",
            entities=base.entities,
            variables=base.variables,
            transitions=base.transitions,
            invariants=(
                StateInvariant(
                    "GINV-1",
                    "Global",
                    _claim_ref("REQ-001", "global_invariants[0]", ProvenanceKind.EXPLICIT),
                ),
            ),
        )
        res_ginv = validate_state_model(bad_ginv_model, spec=spec_with_ginv)
        self.assertFalse(res_ginv.is_valid)
        self.assertIn("PROVENANCE_MISMATCH", {i.code for i in res_ginv.issues})

        # Contradictory postconditions + zero increment + JSON collection limit
        bad_post = StateModel(
            model_id="SM-post",
            spec_id="spec-1",
            entities=base.entities,
            variables=base.variables,
            transitions=(
                StateTransition(
                    "T-post",
                    "Post",
                    "Order",
                    _claim_ref("REQ-001", "action"),
                    preconditions=(
                        StateCondition(
                            "C-in",
                            "Order.status",
                            ComparisonOp.IN,
                            ("active", "cancelled"),
                            _claim_ref(),
                        ),
                    ),
                    postconditions=(
                        StateCondition("P1", "Order.status", ComparisonOp.EQ, "active", _claim_ref()),
                        StateCondition("P2", "Order.status", ComparisonOp.EQ, "cancelled", _claim_ref()),
                    ),
                    mutations=(
                        StateMutation("M-zero", "Product.inventory", MutationOp.INCREMENT, _claim_ref(), operand=0),
                    ),
                ),
            ),
        )
        res_post = validate_state_model(
            bad_post, limits=StateFlowLimits(max_json_collection_size=1)
        )
        self.assertFalse(res_post.is_valid)
        codes = {i.code for i in res_post.issues}
        self.assertIn("CONTRADICTORY_CONDITION", codes)
        self.assertIn("TYPE_INCOMPATIBLE", codes)
        self.assertIn("LIMIT_EXCEEDED", codes)


if __name__ == "__main__":
    unittest.main()
