"""Offline unit tests for Requirement Intelligence models and grounding validator."""

from dataclasses import FrozenInstanceError
import unittest

from featureguard.requirements import (
    AmbiguityFlag,
    AtomicRequirement,
    ClarificationRecord,
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    GroundingValidationError,
    Invariant,
    ProvenanceKind,
    ProvenancedClaim,
    RequirementStatus,
    SourceSpan,
    compute_text_hashes,
    is_authoritative_claim,
    normalize_requirement_text,
    resolve_unique_source_span,
    validate_requirement,
    validate_source_span,
    validate_spec,
)


class TestRequirementModels(unittest.TestCase):
    """Tests for model construction, immutability, and field validation."""

    def test_models_are_immutable(self) -> None:
        span = SourceSpan(char_start=0, char_end=5, line_start=1, line_end=1, excerpt="hello")
        claim = ProvenancedClaim(text="hello", provenance=ProvenanceKind.EXPLICIT, source_span=span)
        with self.assertRaises(FrozenInstanceError):
            span.excerpt = "world"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            claim.text = "world"  # type: ignore[misc]

    def test_invalid_source_span_and_requirement_ids_rejected(self) -> None:
        with self.assertRaises(ValueError):
            SourceSpan(char_start=-1, char_end=4, line_start=1, line_end=1, excerpt="abcd")
        with self.assertRaises(ValueError):
            SourceSpan(char_start=2, char_end=2, line_start=1, line_end=1, excerpt="")
        with self.assertRaises(ValueError):
            SourceSpan(char_start=0, char_end=4, line_start=1, line_end=1, excerpt="abc")
        with self.assertRaises(ValueError):
            SourceSpan(char_start=0, char_end=2, line_start=2, line_end=1, excerpt="ab")

        span = SourceSpan(char_start=0, char_end=4, line_start=1, line_end=1, excerpt="User")
        with self.assertRaises(ValueError):
            AtomicRequirement(
                requirement_id="INVALID-1",
                title="Test",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim(text="login", provenance=ProvenanceKind.EXPLICIT),
                expected_outcomes=(),
                constraints=(),
                invariants=(),
                source_span=span,
                status=RequirementStatus.NEEDS_CLARIFICATION,
            )

    def test_human_readable_invariant_cannot_carry_structured_condition(self) -> None:
        inv = Invariant(
            invariant_id="INV-001",
            description="Deleted orders cannot be retrieved.",
            provenance=ProvenanceKind.EXPLICIT,
            evaluability=EvaluabilityKind.HUMAN_READABLE_ONLY,
        )
        self.assertIsNone(inv.structured_condition)

        with self.assertRaises(ValueError):
            Invariant(
                invariant_id="INV-002",
                description="Deleted orders cannot be retrieved.",
                provenance=ProvenanceKind.EXPLICIT,
                evaluability=EvaluabilityKind.HUMAN_READABLE_ONLY,
                structured_condition="GET /orders/{id} == 404",
            )

        with self.assertRaises(ValueError):
            Invariant(
                invariant_id="INV-003",
                description="Balance >= 0",
                provenance=ProvenanceKind.EXPLICIT,
                evaluability=EvaluabilityKind.STRUCTURED_CANDIDATE,
                structured_condition="   ",
            )


class TestNormalizationHashingAndSpans(unittest.TestCase):
    """Tests for normalization, SHA-256 hashing, and SourceSpan grounding."""

    def test_original_vs_normalized_hashes_and_determinism(self) -> None:
        crlf_text = "Line one.\r\nLine two.\r\n"
        lf_text = "Line one.\nLine two.\n"

        norm1, orig_h1, norm_h1 = compute_text_hashes(crlf_text)
        norm2, orig_h2, norm_h2 = compute_text_hashes(lf_text)

        self.assertEqual(norm1, lf_text)
        self.assertEqual(norm1, norm2)
        self.assertNotEqual(orig_h1, orig_h2)
        self.assertEqual(norm_h1, norm_h2)
        self.assertEqual(compute_text_hashes(crlf_text), (norm1, orig_h1, norm_h1))

    def test_unicode_character_offsets_and_line_consistency(self) -> None:
        # Multi-byte UTF-8 characters ('é', '€') must use Python str character offsets.
        text = normalize_requirement_text("Café price:\nMust be >= 10€.")
        span = resolve_unique_source_span(text, "Must be >= 10€.")
        self.assertEqual(span.char_start, 12)
        self.assertEqual(span.char_end, 27)
        self.assertEqual(span.line_start, 2)
        self.assertEqual(span.line_end, 2)
        validate_source_span(span, text)

    def test_mismatched_out_of_range_and_ambiguous_spans_rejected(self) -> None:
        text = "Users can login.\nUsers can login."
        with self.assertRaises(GroundingValidationError):
            resolve_unique_source_span(text, "Users can login.")
        with self.assertRaises(GroundingValidationError):
            resolve_unique_source_span(text, "Nonexistent text")

        bad_line = SourceSpan(char_start=0, char_end=5, line_start=2, line_end=2, excerpt="Users")
        with self.assertRaises(GroundingValidationError):
            validate_source_span(bad_line, text)

        out_of_range = SourceSpan(
            char_start=len(text) - 2,
            char_end=len(text) + 3,
            line_start=2,
            line_end=2,
            excerpt="12345",
        )
        with self.assertRaises(GroundingValidationError):
            validate_source_span(out_of_range, text)


class TestSpecAndProvenanceValidation(unittest.TestCase):
    """Tests for spec consistency, clarification references, and authority rules."""

    def test_inferred_claims_cannot_be_marked_clear_authoritative(self) -> None:
        text = "A customer can cancel an order."
        norm, orig_hash, norm_hash = compute_text_hashes(text)
        span = resolve_unique_source_span(norm, text)

        inferred_outcome = ProvenancedClaim(
            text="Order inventory is restored.",
            provenance=ProvenanceKind.INFERRED,
        )
        self.assertFalse(is_authoritative_claim(inferred_outcome))

        req_clear_with_inferred = AtomicRequirement(
            requirement_id="REQ-001",
            title="Cancel order",
            actor=ProvenancedClaim(
                text="customer",
                provenance=ProvenanceKind.EXPLICIT,
                source_span=resolve_unique_source_span(norm, "customer"),
            ),
            preconditions=(),
            action=ProvenancedClaim(
                text="cancel an order",
                provenance=ProvenanceKind.EXPLICIT,
                source_span=resolve_unique_source_span(norm, "cancel an order"),
            ),
            expected_outcomes=(inferred_outcome,),
            constraints=(),
            invariants=(),
            source_span=span,
            status=RequirementStatus.CLEAR,
        )
        with self.assertRaises(GroundingValidationError):
            validate_requirement(req_clear_with_inferred, norm)

        req_uncertain = AtomicRequirement(
            requirement_id="REQ-001",
            title="Cancel order",
            actor=ProvenancedClaim(
                text="customer",
                provenance=ProvenanceKind.EXPLICIT,
                source_span=resolve_unique_source_span(norm, "customer"),
            ),
            preconditions=(),
            action=ProvenancedClaim(
                text="cancel an order",
                provenance=ProvenanceKind.EXPLICIT,
                source_span=resolve_unique_source_span(norm, "cancel an order"),
            ),
            expected_outcomes=(inferred_outcome,),
            constraints=(),
            invariants=(),
            source_span=span,
            status=RequirementStatus.NEEDS_CLARIFICATION,
            ambiguities=(
                AmbiguityFlag(
                    code="MISSING_OUTCOME",
                    message="No explicit cancellation outcome specified.",
                    question_for_user="What should happen when an order is cancelled?",
                ),
            ),
        )
        spec = ExpectedBehaviourSpec(
            spec_id="spec-1",
            original_text_sha256=orig_hash,
            normalized_text_sha256=norm_hash,
            requirements=(req_uncertain,),
            clarification_questions=("What should happen when an order is cancelled?",),
        )
        validate_spec(spec, text)

    def test_unspecified_constraint_cannot_be_marked_clear(self) -> None:
        text = "A customer can cancel an order and order is cancelled."
        norm, _, _ = compute_text_hashes(text)
        span = resolve_unique_source_span(norm, text)
        req = AtomicRequirement(
            requirement_id="REQ-001",
            title="Cancel order",
            actor=ProvenancedClaim(
                text="customer",
                provenance=ProvenanceKind.EXPLICIT,
                source_span=resolve_unique_source_span(norm, "customer"),
            ),
            preconditions=(),
            action=ProvenancedClaim(
                text="cancel an order",
                provenance=ProvenanceKind.EXPLICIT,
                source_span=resolve_unique_source_span(norm, "cancel an order"),
            ),
            expected_outcomes=(
                ProvenancedClaim(
                    text="order is cancelled",
                    provenance=ProvenanceKind.EXPLICIT,
                    source_span=resolve_unique_source_span(norm, "order is cancelled"),
                ),
            ),
            constraints=(
                ProvenancedClaim(text="Cancellation window", provenance=ProvenanceKind.UNSPECIFIED),
            ),
            invariants=(),
            source_span=span,
            status=RequirementStatus.CLEAR,
        )
        with self.assertRaises(GroundingValidationError):
            validate_requirement(req, norm)

    def test_explicit_claims_and_invariants_require_source_span(self) -> None:
        text = "A customer can cancel an order and order is cancelled."
        norm, orig_hash, norm_hash = compute_text_hashes(text)
        span = resolve_unique_source_span(norm, text)
        action_ok = ProvenancedClaim(
            text="cancel an order",
            provenance=ProvenanceKind.EXPLICIT,
            source_span=resolve_unique_source_span(norm, "cancel an order"),
        )
        outcome_ok = ProvenancedClaim(
            text="order is cancelled",
            provenance=ProvenanceKind.EXPLICIT,
            source_span=resolve_unique_source_span(norm, "order is cancelled"),
        )
        ungrounded = ProvenancedClaim(text="ungrounded", provenance=ProvenanceKind.EXPLICIT)

        bad_reqs = [
            AtomicRequirement("REQ-001", "T", ungrounded, (), action_ok, (outcome_ok,), (), (), span, RequirementStatus.CLEAR),
            AtomicRequirement("REQ-001", "T", None, (ungrounded,), action_ok, (outcome_ok,), (), (), span, RequirementStatus.CLEAR),
            AtomicRequirement("REQ-001", "T", None, (), ungrounded, (outcome_ok,), (), (), span, RequirementStatus.NEEDS_CLARIFICATION),
            AtomicRequirement("REQ-001", "T", None, (), action_ok, (ungrounded,), (), (), span, RequirementStatus.CLEAR),
            AtomicRequirement("REQ-001", "T", None, (), action_ok, (outcome_ok,), (ungrounded,), (), span, RequirementStatus.CLEAR),
            AtomicRequirement(
                "REQ-001", "T", None, (), action_ok, (outcome_ok,), (),
                (Invariant("INV-1", "No span", ProvenanceKind.EXPLICIT, EvaluabilityKind.HUMAN_READABLE_ONLY),),
                span, RequirementStatus.CLEAR,
            ),
        ]
        for bad_req in bad_reqs:
            with self.subTest(bad_req=bad_req):
                with self.assertRaises(GroundingValidationError):
                    validate_requirement(bad_req, norm)

        req_ok = AtomicRequirement("REQ-001", "T", None, (), action_ok, (outcome_ok,), (), (), span, RequirementStatus.CLEAR)
        spec_bad_global = ExpectedBehaviourSpec(
            spec_id="spec-bad-global",
            original_text_sha256=orig_hash,
            normalized_text_sha256=norm_hash,
            requirements=(req_ok,),
            global_invariants=(
                Invariant("INV-G1", "Global no span", ProvenanceKind.EXPLICIT, EvaluabilityKind.HUMAN_READABLE_ONLY),
            ),
        )
        with self.assertRaises(GroundingValidationError):
            validate_spec(spec_bad_global, text)

    def test_duplicate_ids_and_invalid_clarification_references_rejected(self) -> None:
        text = "A customer can cancel an order.\nAn admin can refund an order."
        norm, orig_hash, norm_hash = compute_text_hashes(text)
        span1 = resolve_unique_source_span(norm, "A customer can cancel an order.")
        span2 = resolve_unique_source_span(norm, "An admin can refund an order.")

        clarified_outcome = ProvenancedClaim(
            text="Order status becomes cancelled.",
            provenance=ProvenanceKind.CLARIFIED,
            clarification_id="CLR-001",
        )
        self.assertTrue(is_authoritative_claim(clarified_outcome))

        req1 = AtomicRequirement(
            requirement_id="REQ-001",
            title="Cancel order",
            actor=None,
            preconditions=(),
            action=ProvenancedClaim(
                text="cancel an order",
                provenance=ProvenanceKind.EXPLICIT,
                source_span=resolve_unique_source_span(norm, "cancel an order"),
            ),
            expected_outcomes=(clarified_outcome,),
            constraints=(),
            invariants=(),
            source_span=span1,
            status=RequirementStatus.CLEAR,
        )
        req2_dup = AtomicRequirement(
            requirement_id="REQ-001",
            title="Refund order",
            actor=None,
            preconditions=(),
            action=ProvenancedClaim(
                text="refund an order",
                provenance=ProvenanceKind.EXPLICIT,
                source_span=resolve_unique_source_span(norm, "refund an order"),
            ),
            expected_outcomes=(
                ProvenancedClaim(
                    text="An admin can refund an order.",
                    provenance=ProvenanceKind.EXPLICIT,
                    source_span=span2,
                ),
            ),
            constraints=(),
            invariants=(),
            source_span=span2,
            status=RequirementStatus.CLEAR,
        )

        # Missing clarification record
        spec_missing_clr = ExpectedBehaviourSpec(
            spec_id="spec-missing-clr",
            original_text_sha256=orig_hash,
            normalized_text_sha256=norm_hash,
            requirements=(req1,),
            clarifications_applied=(),
        )
        with self.assertRaises(GroundingValidationError):
            validate_spec(spec_missing_clr, text)

        # Duplicate requirement ID
        spec_dup_id = ExpectedBehaviourSpec(
            spec_id="spec-dup",
            original_text_sha256=orig_hash,
            normalized_text_sha256=norm_hash,
            requirements=(req1, req2_dup),
            clarifications_applied=(
                ClarificationRecord(
                    clarification_id="CLR-001",
                    requirement_id="REQ-001",
                    question="What happens?",
                    answer="Status becomes cancelled.",
                ),
            ),
        )
        with self.assertRaises(GroundingValidationError):
            validate_spec(spec_dup_id, text)

        # Valid clarified spec passes
        spec_valid = ExpectedBehaviourSpec(
            spec_id="spec-ok",
            original_text_sha256=orig_hash,
            normalized_text_sha256=norm_hash,
            requirements=(req1,),
            clarifications_applied=(
                ClarificationRecord(
                    clarification_id="CLR-001",
                    requirement_id="REQ-001",
                    question="What happens?",
                    answer="Status becomes cancelled.",
                ),
            ),
        )
        validate_spec(spec_valid, text)


if __name__ == "__main__":
    unittest.main()
