"""Unit tests for deterministic M3 ExpectedBehaviourSpec -> M6 StateModel builder."""

import hashlib
import unittest

from featureguard.requirements.models import (
    AmbiguityFlag,
    AtomicRequirement,
    ClarificationRecord,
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
    StateFlowLimits,
    StateModel,
    StateTransition,
    build_state_model,
    validate_state_model,
)


def _span(text: str = "excerpt") -> SourceSpan:
    return SourceSpan(0, len(text), 1, 1, text)


def _claim(
    text: str,
    prov: ProvenanceKind = ProvenanceKind.EXPLICIT,
    clarification_id: str | None = None,
) -> ProvenancedClaim:
    return ProvenancedClaim(
        text=text,
        provenance=prov,
        source_span=_span(text) if prov is ProvenanceKind.EXPLICIT else None,
        clarification_id=clarification_id,
    )


class TestStateModelBuilder(unittest.TestCase):
    """Tests for conservative deterministic M3 -> StateModel conversion."""

    def test_actor_preserved_as_role_metadata_without_fabricating_entities(self) -> None:
        digest = hashlib.sha256(b"spec").hexdigest()
        req1 = AtomicRequirement(
            requirement_id="REQ-001",
            title="Create order",
            actor=_claim("Customer"),
            preconditions=(_claim("Customer is logged in"),),
            action=_claim("Submit order"),
            expected_outcomes=(_claim("Returns 201 Created"), _claim("Returns order_id")),
            constraints=(_claim("Must be idempotent"),),
            invariants=(),
            source_span=_span("Submit order"),
            status=RequirementStatus.CLEAR,
        )
        req2 = AtomicRequirement(
            requirement_id="REQ-002",
            title="Reset password",
            actor=_claim("Customer"),
            preconditions=(),
            action=_claim("Request password reset", ProvenanceKind.CLARIFIED, clarification_id="CLR-1"),
            expected_outcomes=(),
            constraints=(),
            invariants=(),
            source_span=_span("Request password reset"),
            status=RequirementStatus.CLEAR,
        )
        req3 = AtomicRequirement(
            requirement_id="REQ-003",
            title="Approve refund",
            actor=_claim("Admin"),
            preconditions=(),
            action=_claim("Approve refund"),
            expected_outcomes=(),
            constraints=(),
            invariants=(),
            source_span=_span("Approve refund"),
            status=RequirementStatus.CLEAR,
        )
        req4 = AtomicRequirement(
            requirement_id="REQ-004",
            title="System health check",
            actor=None,
            preconditions=(),
            action=_claim("Return health ok"),
            expected_outcomes=(),
            constraints=(),
            invariants=(),
            source_span=_span("Return health ok"),
            status=RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec(
            spec_id="spec-1",
            original_text_sha256=digest,
            normalized_text_sha256=digest,
            requirements=(req1, req2, req3, req4),
            clarifications_applied=(
                ClarificationRecord("CLR-1", "REQ-002", "Who resets?", "Customer"),
            ),
        )

        res1 = build_state_model(spec)
        res2 = build_state_model(spec)
        self.assertEqual(res1, res2)
        self.assertIsNotNone(res1.model)
        assert res1.model is not None

        # Structurally valid, but NOT fully authoritative because target entities & prose are unresolved
        self.assertTrue(res1.is_structurally_valid)
        self.assertFalse(res1.is_fully_authoritative)
        self.assertTrue(res1.has_unresolved_elements)

        # No fake StateEntity objects fabricated from actor roles or requirement IDs
        self.assertEqual(res1.model.entities, ())

        t1, t2, t3, t4 = res1.model.transitions
        self.assertIsNone(t1.entity_name)
        self.assertEqual(t1.actor_label, "Customer")
        self.assertEqual(t1.actor_claim.claim_ref, "actor")  # type: ignore[union-attr]
        self.assertEqual(t2.actor_label, "Customer")
        self.assertEqual(t2.action_claim.provenance, ProvenanceKind.CLARIFIED)
        self.assertEqual(t2.action_claim.clarification_id, "CLR-1")
        self.assertEqual(t3.actor_label, "Admin")
        self.assertIsNone(t4.actor_label)
        self.assertIsNone(t4.actor_claim)

        # Free-form claims preserved in source_claims & unspecified_details, never guessed as mutations
        self.assertEqual(t1.mutations, ())
        self.assertTrue(any("expected_outcomes[1]" in detail for detail in t1.unspecified_details))
        self.assertTrue(
            any(ref.requirement_id == "REQ-001" and ref.claim_ref == "constraints[0]" for ref in res1.source_claims)
        )
        self.assertTrue(any(i.code == "UNRESOLVED_TARGET_ENTITY" for i in res1.build_issues))
        self.assertTrue(any(i.code == "UNSUPPORTED_FREE_FORM_CLAIM" for i in res1.build_issues))

    def test_inferred_conflicting_ambiguous_and_invariants(self) -> None:
        digest = hashlib.sha256(b"spec2").hexdigest()
        req_inf = AtomicRequirement(
            requirement_id="REQ-001",
            title="Auto-restore inventory",
            actor=None,
            preconditions=(),
            action=_claim("Restore inventory", ProvenanceKind.INFERRED),
            expected_outcomes=(_claim("Inventory increases", ProvenanceKind.INFERRED),),
            constraints=(),
            invariants=(
                Invariant(
                    "INV-1",
                    "Inventory non-negative",
                    ProvenanceKind.EXPLICIT,
                    EvaluabilityKind.STRUCTURED_CANDIDATE,
                    structured_condition="inventory >= 0",
                    source_span=_span("Inventory non-negative"),
                ),
            ),
            source_span=_span("Restore inventory"),
            status=RequirementStatus.NEEDS_CLARIFICATION,
            ambiguities=(AmbiguityFlag("AMB-1", "Unclear", "Does cancel restore stock?"),),
        )
        req_conf = AtomicRequirement(
            requirement_id="REQ-002",
            title="Retention conflict",
            actor=None,
            preconditions=(),
            action=_claim("Retain orders", ProvenanceKind.CONFLICTING),
            expected_outcomes=(),
            constraints=(),
            invariants=(),
            source_span=_span("Retain orders"),
            status=RequirementStatus.CONFLICTING,
        )
        ginv = Invariant(
            "GINV-1",
            "Audit log stays readable",
            ProvenanceKind.EXPLICIT,
            EvaluabilityKind.HUMAN_READABLE_ONLY,
            source_span=_span("Audit log stays readable"),
        )
        spec = ExpectedBehaviourSpec(
            spec_id="spec-2",
            original_text_sha256=digest,
            normalized_text_sha256=digest,
            requirements=(req_inf, req_conf),
            global_invariants=(ginv,),
        )

        res = build_state_model(spec)
        self.assertTrue(res.is_structurally_valid)
        self.assertFalse(res.is_fully_authoritative)
        self.assertTrue(res.has_unresolved_elements)
        assert res.model is not None

        issue_codes = {i.code for i in res.build_issues}
        self.assertIn("NON_AUTHORITATIVE_CLAIM", issue_codes)
        self.assertIn("UNRESOLVED_AMBIGUITY", issue_codes)
        self.assertIn("CONFLICTING_REQUIREMENT", issue_codes)
        self.assertIn("UNSUPPORTED_STRUCTURED_CONDITION", issue_codes)
        self.assertIn("UNSUPPORTED_PROSE_INVARIANT", issue_codes)

        self.assertEqual(res.model.invariants[0].source_claim.requirement_id, "REQ-001")
        self.assertEqual(res.model.invariants[0].source_claim.claim_ref, "invariants[0]")
        self.assertEqual(res.model.invariants[1].source_claim.requirement_id, "GLOBAL")
        self.assertEqual(res.model.invariants[1].source_claim.claim_ref, "global_invariants[0]")
        self.assertIsNone(res.model.invariants[0].condition)

    def test_empty_spec_duplicate_invariant_validator_and_limits(self) -> None:
        digest = hashlib.sha256(b"empty").hexdigest()
        empty_spec = ExpectedBehaviourSpec("spec-empty", digest, digest, ())
        res_empty = build_state_model(empty_spec)
        self.assertTrue(res_empty.is_structurally_valid)
        self.assertTrue(any(i.code == "EMPTY_SPECIFICATION" for i in res_empty.build_issues))

        dup_inv = Invariant(
            "INV-DUP",
            "Same id",
            ProvenanceKind.EXPLICIT,
            EvaluabilityKind.HUMAN_READABLE_ONLY,
            source_span=_span("Same id"),
        )
        req1 = AtomicRequirement(
            requirement_id="REQ-001",
            title="Ping",
            actor=_claim("Client"),
            preconditions=(),
            action=_claim("Ping service"),
            expected_outcomes=(),
            constraints=(),
            invariants=(dup_inv,),
            source_span=_span("Ping service"),
            status=RequirementStatus.CLEAR,
        )
        req2 = AtomicRequirement(
            requirement_id="REQ-002",
            title="Health",
            actor=_claim("Admin"),
            preconditions=(),
            action=_claim("Check health"),
            expected_outcomes=(),
            constraints=(),
            invariants=(dup_inv,),
            source_span=_span("Check health"),
            status=RequirementStatus.CLEAR,
        )
        dup_spec = ExpectedBehaviourSpec("spec-dup", digest, digest, (req1, req2))
        res_dup = build_state_model(dup_spec)
        # Validator detects duplicate invariant_id across requirements
        self.assertFalse(res_dup.is_structurally_valid)
        assert res_dup.validation is not None
        self.assertIn("DUPLICATE_ID", {i.code for i in res_dup.validation.issues})

        res_lim = build_state_model(dup_spec, limits=StateFlowLimits(max_transitions=1))
        self.assertIsNone(res_lim.model)
        self.assertFalse(res_lim.is_structurally_valid)
        self.assertIn("BUILD_LIMIT_EXCEEDED", {i.code for i in res_lim.build_issues})

    def test_clarification_provenance_validation_and_spec_immutability(self) -> None:
        digest = hashlib.sha256(b"clr").hexdigest()
        req1 = AtomicRequirement(
            requirement_id="REQ-001",
            title="Create order",
            actor=None,
            preconditions=(),
            action=_claim("Submit order", ProvenanceKind.CLARIFIED, clarification_id="CLR-1"),
            expected_outcomes=(),
            constraints=(),
            invariants=(),
            source_span=_span("Submit order"),
            status=RequirementStatus.CLEAR,
        )
        req2 = AtomicRequirement(
            requirement_id="REQ-002",
            title="Cancel order",
            actor=None,
            preconditions=(),
            action=_claim("Cancel order", ProvenanceKind.CLARIFIED, clarification_id="CLR-2"),
            expected_outcomes=(),
            constraints=(),
            invariants=(),
            source_span=_span("Cancel order"),
            status=RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec(
            spec_id="spec-clr",
            original_text_sha256=digest,
            normalized_text_sha256=digest,
            requirements=(req1, req2),
            clarifications_applied=(
                ClarificationRecord("CLR-1", "REQ-001", "Action?", "Submit order"),
                ClarificationRecord("CLR-2", "REQ-002", "Action?", "Cancel order"),
            ),
        )
        res = build_state_model(spec)
        self.assertTrue(res.is_structurally_valid)
        # Input spec remains unchanged
        self.assertEqual(spec.requirements[0].action.clarification_id, "CLR-1")
        self.assertEqual(len(spec.clarifications_applied), 2)

        # Non-CLARIFIED ClaimSourceRef cannot carry clarification_id
        with self.assertRaises(ValueError):
            ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT, clarification_id="CLR-1")

        # Unknown clarification_id rejected by validate_state_model
        unknown_clr_model = StateModel(
            model_id="SM-bad-clr",
            spec_id="spec-clr",
            transitions=(
                StateTransition(
                    "T-REQ-001",
                    "Create order",
                    None,
                    ClaimSourceRef("REQ-001", "action", ProvenanceKind.CLARIFIED, clarification_id="CLR-999"),
                ),
            ),
        )
        v_unknown = validate_state_model(unknown_clr_model, spec=spec)
        self.assertFalse(v_unknown.is_valid)
        self.assertIn("UNKNOWN_CLARIFICATION_ID", {i.code for i in v_unknown.issues})

        # Clarification belonging to REQ-002 attached to REQ-001 rejected
        wrong_req_model = StateModel(
            model_id="SM-wrong-req",
            spec_id="spec-clr",
            transitions=(
                StateTransition(
                    "T-REQ-001",
                    "Create order",
                    None,
                    ClaimSourceRef("REQ-001", "action", ProvenanceKind.CLARIFIED, clarification_id="CLR-2"),
                ),
            ),
        )
        v_wrong_req = validate_state_model(wrong_req_model, spec=spec)
        self.assertFalse(v_wrong_req.is_valid)
        self.assertIn("CLARIFICATION_REQUIREMENT_MISMATCH", {i.code for i in v_wrong_req.issues})

    def test_missing_clarification_id_and_claim_mismatch_rejected(self) -> None:
        digest = hashlib.sha256(b"clr-claim").hexdigest()
        req = AtomicRequirement(
            requirement_id="REQ-001",
            title="Create order",
            actor=None,
            preconditions=(),
            action=_claim("Submit order", ProvenanceKind.CLARIFIED, clarification_id="CLR-1"),
            expected_outcomes=(
                _claim("Returns 201", ProvenanceKind.CLARIFIED, clarification_id="CLR-2"),
            ),
            constraints=(),
            invariants=(),
            source_span=_span("Submit order"),
            status=RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec(
            spec_id="spec-clr-claim",
            original_text_sha256=digest,
            normalized_text_sha256=digest,
            requirements=(req,),
            clarifications_applied=(
                ClarificationRecord("CLR-1", "REQ-001", "Action?", "Submit order"),
                ClarificationRecord("CLR-2", "REQ-001", "Status?", "Returns 201"),
            ),
        )

        # 1. MISSING_CLARIFICATION_ID: CLARIFIED provenance with clarification_id=None
        missing_clr_model = StateModel(
            model_id="SM-missing-clr",
            spec_id="spec-clr-claim",
            transitions=(
                StateTransition(
                    "T-REQ-001",
                    "Create order",
                    None,
                    ClaimSourceRef("REQ-001", "action", ProvenanceKind.CLARIFIED, clarification_id=None),
                ),
            ),
        )
        v_missing = validate_state_model(missing_clr_model, spec=spec)
        self.assertFalse(v_missing.is_valid)
        self.assertFalse(v_missing.is_fully_authoritative)
        self.assertIn("MISSING_CLARIFICATION_ID", {i.code for i in v_missing.issues})

        # 2. CLARIFICATION_CLAIM_MISMATCH: CLR-2 belongs to REQ-001 but supports expected_outcomes[0], not action
        claim_mismatch_model = StateModel(
            model_id="SM-claim-mismatch",
            spec_id="spec-clr-claim",
            transitions=(
                StateTransition(
                    "T-REQ-001",
                    "Create order",
                    None,
                    ClaimSourceRef("REQ-001", "action", ProvenanceKind.CLARIFIED, clarification_id="CLR-2"),
                ),
            ),
        )
        v_mismatch = validate_state_model(claim_mismatch_model, spec=spec)
        self.assertFalse(v_mismatch.is_valid)
        self.assertFalse(v_mismatch.is_fully_authoritative)
        self.assertIn("CLARIFICATION_CLAIM_MISMATCH", {i.code for i in v_mismatch.issues})


if __name__ == "__main__":
    unittest.main()
