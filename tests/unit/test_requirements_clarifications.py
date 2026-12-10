"""Offline unit tests for the Requirement Intelligence clarification lifecycle."""

from dataclasses import replace
from datetime import datetime, timezone
import unittest

from featureguard.requirements import (
    AmbiguityFlag,
    AtomicRequirement,
    ClarificationError,
    ClarificationInput,
    ExpectedBehaviourSpec,
    GroundingValidationError,
    ProvenanceKind,
    ProvenancedClaim,
    RequirementStatus,
    apply_clarifications,
    compute_text_hashes,
    resolve_unique_source_span,
    validate_spec,
)


def _sample_spec() -> tuple[str, ExpectedBehaviourSpec]:
    text = (
        "A customer can cancel an order.\n"
        "Orders are deleted immediately or retained for 30 days."
    )
    norm, orig_hash, norm_hash = compute_text_hashes(text)
    span1 = resolve_unique_source_span(norm, "A customer can cancel an order.")
    span2 = resolve_unique_source_span(
        norm, "Orders are deleted immediately or retained for 30 days."
    )

    req1 = AtomicRequirement(
        requirement_id="REQ-001",
        title="Cancel order",
        actor=ProvenancedClaim(
            text="customer",
            provenance=ProvenanceKind.EXPLICIT,
            source_span=resolve_unique_source_span(norm, "customer"),
        ),
        preconditions=(
            ProvenancedClaim(text="Order exists", provenance=ProvenanceKind.INFERRED),
        ),
        action=ProvenancedClaim(
            text="cancel an order",
            provenance=ProvenanceKind.EXPLICIT,
            source_span=resolve_unique_source_span(norm, "cancel an order"),
        ),
        expected_outcomes=(
            ProvenancedClaim(
                text="Inventory is restored.",
                provenance=ProvenanceKind.INFERRED,
            ),
        ),
        constraints=(),
        invariants=(),
        source_span=span1,
        status=RequirementStatus.NEEDS_CLARIFICATION,
        ambiguities=(
            AmbiguityFlag(
                code="MISSING_OUTCOME",
                message="No cancellation outcome specified.",
                question_for_user="What happens when an order is cancelled?",
            ),
            AmbiguityFlag(
                code="MISSING_WINDOW",
                message="No cancellation deadline specified.",
                question_for_user="When can an order be cancelled?",
            ),
        ),
    )

    req2 = AtomicRequirement(
        requirement_id="REQ-002",
        title="Order retention",
        actor=None,
        preconditions=(),
        action=ProvenancedClaim(
            text="Orders are deleted immediately or retained for 30 days.",
            provenance=ProvenanceKind.EXPLICIT,
            source_span=span2,
        ),
        expected_outcomes=(
            ProvenancedClaim(
                text="deleted vs retained",
                provenance=ProvenanceKind.CONFLICTING,
            ),
        ),
        constraints=(),
        invariants=(),
        source_span=span2,
        status=RequirementStatus.CONFLICTING,
        ambiguities=(
            AmbiguityFlag(
                code="CONFLICT",
                message="Contradictory retention rules.",
                question_for_user="Are orders deleted immediately or retained for 30 days?",
            ),
        ),
    )

    spec = ExpectedBehaviourSpec(
        spec_id="spec-sample",
        original_text_sha256=orig_hash,
        normalized_text_sha256=norm_hash,
        requirements=(req1, req2),
        clarification_questions=(
            "What happens when an order is cancelled?",
            "When can an order be cancelled?",
            "Are orders deleted immediately or retained for 30 days?",
        ),
    )
    return text, spec


class TestClarificationLifecycle(unittest.TestCase):
    """Tests for apply_clarifications, scoping, provenance, and validation."""

    def test_single_and_multiple_clarifications_preserve_immutability_and_hashes(self) -> None:
        text, orig_spec = _sample_spec()
        ts = datetime(2026, 12, 10, 18, 25, 0, tzinfo=timezone.utc)

        # Resolve first ambiguity on REQ-001; second ambiguity remains open
        step1_spec = apply_clarifications(
            orig_spec,
            [
                ClarificationInput(
                    clarification_id="CLR-001",
                    requirement_id="REQ-001",
                    question="What happens when an order is cancelled?",
                    answer="Order status becomes cancelled.",
                    target_field="expected_outcomes",
                    answered_at=ts,
                )
            ],
            original_text=text,
        )

        # Original spec is completely untouched
        self.assertEqual(len(orig_spec.clarifications_applied), 0)
        self.assertIs(orig_spec.requirements[0].status, RequirementStatus.NEEDS_CLARIFICATION)

        # Revised spec preserves hashes, SourceSpans, and unrelated INFERRED claims
        self.assertEqual(step1_spec.original_text_sha256, orig_spec.original_text_sha256)
        self.assertEqual(step1_spec.normalized_text_sha256, orig_spec.normalized_text_sha256)
        self.assertEqual(step1_spec.requirements[0].source_span, orig_spec.requirements[0].source_span)
        self.assertIs(
            step1_spec.requirements[0].preconditions[0].provenance,
            ProvenanceKind.INFERRED,
        )
        self.assertIs(
            step1_spec.requirements[0].expected_outcomes[0].provenance,
            ProvenanceKind.INFERRED,
        )
        # Newly clarified outcome has CLARIFIED provenance and no invented SourceSpan
        clarified = step1_spec.requirements[0].expected_outcomes[1]
        self.assertIs(clarified.provenance, ProvenanceKind.CLARIFIED)
        self.assertEqual(clarified.clarification_id, "CLR-001")
        self.assertIsNone(clarified.source_span)
        # Still NEEDS_CLARIFICATION because second ambiguity is open
        self.assertIs(step1_spec.requirements[0].status, RequirementStatus.NEEDS_CLARIFICATION)

        # Resolve second ambiguity on REQ-001 -> REQ-001 becomes CLEAR; REQ-002 untouched
        step2_spec = apply_clarifications(
            step1_spec,
            [
                ClarificationInput(
                    clarification_id="CLR-002",
                    requirement_id="REQ-001",
                    question="When can an order be cancelled?",
                    answer="Before shipment.",
                    target_field="constraints",
                )
            ],
            original_text=text,
        )
        self.assertIs(step2_spec.requirements[0].status, RequirementStatus.CLEAR)
        self.assertEqual(len(step2_spec.clarifications_applied), 2)
        self.assertIs(step2_spec.requirements[1].status, RequirementStatus.CONFLICTING)
        validate_spec(step2_spec, text)

    def test_unresolved_answer_keeps_needs_clarification(self) -> None:
        text, orig_spec = _sample_spec()
        revised = apply_clarifications(
            orig_spec,
            [
                ClarificationInput(
                    clarification_id="CLR-001",
                    requirement_id="REQ-001",
                    question="What happens when an order is cancelled?",
                    answer="Usually cancelled, need to check with billing.",
                    target_field="expected_outcomes",
                    resolved=False,
                )
            ],
            original_text=text,
        )
        self.assertIs(revised.requirements[0].status, RequirementStatus.NEEDS_CLARIFICATION)
        self.assertEqual(len(revised.requirements[0].ambiguities), 2)
        self.assertEqual(len(revised.clarifications_applied), 1)
        # Unresolved answer must NOT promote any claim to CLARIFIED
        self.assertEqual(len(revised.requirements[0].expected_outcomes), 1)
        self.assertIs(
            revised.requirements[0].expected_outcomes[0].provenance,
            ProvenanceKind.INFERRED,
        )

    def test_conflicting_requirement_stays_conflicting(self) -> None:
        text, orig_spec = _sample_spec()
        revised = apply_clarifications(
            orig_spec,
            [
                ClarificationInput(
                    clarification_id="CLR-003",
                    requirement_id="REQ-002",
                    question="Are orders deleted immediately or retained for 30 days?",
                    answer="Deleted immediately.",
                    target_field="expected_outcomes",
                )
            ],
            original_text=text,
        )
        self.assertIs(revised.requirements[1].status, RequirementStatus.CONFLICTING)

    def test_rejects_invalid_ids_empty_inputs_and_mismatched_questions(self) -> None:
        text, orig_spec = _sample_spec()

        with self.assertRaises(ClarificationError):
            ClarificationInput("", "REQ-001", "Q?", "Ans")
        with self.assertRaises(ClarificationError):
            ClarificationInput("CLR-1", "REQ-001", "   ", "Ans")
        with self.assertRaises(ClarificationError):
            ClarificationInput("CLR-1", "REQ-001", "Q?", "   ")
        with self.assertRaises(ClarificationError):
            ClarificationInput("CLR-1", "REQ-001", "Q?", "Ans", target_field="invalid")

        # Unknown requirement ID
        with self.assertRaises(ClarificationError):
            apply_clarifications(
                orig_spec,
                [
                    ClarificationInput(
                        "CLR-1", "REQ-999", "What happens when an order is cancelled?", "Ok."
                    )
                ],
            )

        # Question belonging to REQ-001 cannot be applied to REQ-002
        with self.assertRaises(ClarificationError):
            apply_clarifications(
                orig_spec,
                [
                    ClarificationInput(
                        "CLR-1", "REQ-002", "What happens when an order is cancelled?", "Ok."
                    )
                ],
            )

        # Duplicate clarification ID within batch
        with self.assertRaises(ClarificationError):
            apply_clarifications(
                orig_spec,
                [
                    ClarificationInput(
                        "CLR-DUP", "REQ-001", "What happens when an order is cancelled?", "A."
                    ),
                    ClarificationInput(
                        "CLR-DUP", "REQ-001", "When can an order be cancelled?", "B."
                    ),
                ],
            )

        # Duplicate clarification ID across revisions
        step1 = apply_clarifications(
            orig_spec,
            [
                ClarificationInput(
                    "CLR-1", "REQ-001", "What happens when an order is cancelled?", "A."
                )
            ],
            original_text=text,
        )
        with self.assertRaises(ClarificationError):
            apply_clarifications(
                step1,
                [
                    ClarificationInput(
                        "CLR-1", "REQ-001", "When can an order be cancelled?", "B."
                    )
                ],
            )

    def test_structural_validation_runs_even_when_original_text_omitted(self) -> None:
        _, orig_spec = _sample_spec()
        bad_req = replace(
            orig_spec.requirements[0],
            expected_outcomes=(
                ProvenancedClaim(
                    text="Dangling",
                    provenance=ProvenanceKind.CLARIFIED,
                    clarification_id="CLR-UNKNOWN",
                ),
            ),
        )
        bad_spec = replace(orig_spec, requirements=(bad_req, orig_spec.requirements[1]))
        with self.assertRaises(GroundingValidationError):
            apply_clarifications(
                bad_spec,
                [
                    ClarificationInput(
                        "CLR-2",
                        "REQ-001",
                        "When can an order be cancelled?",
                        "Before shipment.",
                        target_field="constraints",
                    )
                ],
                original_text=None,
            )

    def test_claim_targeting_single_and_multiple_unspecified_claims(self) -> None:
        _, orig_spec = _sample_spec()
        multi_unspec_req = replace(
            orig_spec.requirements[0],
            expected_outcomes=(
                ProvenancedClaim(text="Outcome A", provenance=ProvenanceKind.UNSPECIFIED),
                ProvenancedClaim(text="Outcome B", provenance=ProvenanceKind.UNSPECIFIED),
            ),
        )
        spec = replace(orig_spec, requirements=(multi_unspec_req, orig_spec.requirements[1]))

        # Single-claim field rejects index >= 1
        with self.assertRaises(ClarificationError):
            apply_clarifications(
                spec,
                [
                    ClarificationInput(
                        "CLR-1",
                        "REQ-001",
                        "What happens when an order is cancelled?",
                        "Registered customer",
                        target_field="actor",
                        target_claim_index=1,
                    )
                ],
            )

        # Multiple UNSPECIFIED outcomes with omitted index must fail instead of guessing
        with self.assertRaises(ClarificationError):
            apply_clarifications(
                spec,
                [
                    ClarificationInput(
                        "CLR-1",
                        "REQ-001",
                        "What happens when an order is cancelled?",
                        "Order cancelled.",
                        target_field="expected_outcomes",
                        target_claim_index=None,
                    )
                ],
            )

        # Out-of-range index rejected
        with self.assertRaises(ClarificationError):
            apply_clarifications(
                spec,
                [
                    ClarificationInput(
                        "CLR-1",
                        "REQ-001",
                        "What happens when an order is cancelled?",
                        "Order cancelled.",
                        target_field="expected_outcomes",
                        target_claim_index=5,
                    )
                ],
            )

        # Explicit target_claim_index promotes only index 1, leaving index 0 UNSPECIFIED
        revised = apply_clarifications(
            spec,
            [
                ClarificationInput(
                    "CLR-1",
                    "REQ-001",
                    "What happens when an order is cancelled?",
                    "Order cancelled.",
                    target_field="expected_outcomes",
                    target_claim_index=1,
                )
            ],
        )
        outcomes = revised.requirements[0].expected_outcomes
        self.assertIs(outcomes[0].provenance, ProvenanceKind.UNSPECIFIED)
        self.assertIs(outcomes[1].provenance, ProvenanceKind.CLARIFIED)
        self.assertEqual(outcomes[1].clarification_id, "CLR-1")
        # Still NEEDS_CLARIFICATION because index 0 is UNSPECIFIED and second ambiguity is open
        self.assertIs(revised.requirements[0].status, RequirementStatus.NEEDS_CLARIFICATION)


if __name__ == "__main__":
    unittest.main()
