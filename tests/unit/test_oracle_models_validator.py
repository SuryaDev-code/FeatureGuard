"""Unit tests for Oracle domain models and deterministic mapping validator."""

from dataclasses import FrozenInstanceError
import hashlib
import unittest

from featureguard.models import TestSequence, TestStep
from featureguard.oracle import (
    AssertionKind,
    EvaluationContext,
    GlobalInvariantBinding,
    ImplementationStatus,
    OracleAssertion,
    OracleMapping,
    OracleMappingValidationError,
    OracleVerdictKind,
    RequirementBinding,
    SequenceStepScope,
    VerificationReport,
    validate_oracle_mapping,
)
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


def _span(text: str = "User creates an order") -> SourceSpan:
    return SourceSpan(
        char_start=0,
        char_end=len(text),
        line_start=1,
        line_end=1,
        excerpt=text,
    )


def _claim(
    text: str = "Order is created",
    provenance: ProvenanceKind = ProvenanceKind.EXPLICIT,
    clarification_id: str | None = None,
) -> ProvenancedClaim:
    return ProvenancedClaim(
        text=text,
        provenance=provenance,
        source_span=_span(text) if provenance is ProvenanceKind.EXPLICIT else None,
        clarification_id=clarification_id,
    )


def _make_spec(
    *,
    outcomes: tuple[ProvenancedClaim, ...] | None = None,
    constraints: tuple[ProvenancedClaim, ...] = (),
    preconditions: tuple[ProvenancedClaim, ...] | None = None,
    req_invariants: tuple[Invariant, ...] = (),
    global_invariants: tuple[Invariant, ...] = (),
) -> ExpectedBehaviourSpec:
    digest = hashlib.sha256(b"spec").hexdigest()
    req = AtomicRequirement(
        requirement_id="REQ-001",
        title="Create order",
        actor=_claim("Customer"),
        preconditions=(
            preconditions
            if preconditions is not None
            else (_claim("Customer is authenticated"),)
        ),
        action=_claim("Customer submits order"),
        expected_outcomes=(
            outcomes
            if outcomes is not None
            else (_claim("Returns 201 Created"),)
        ),
        constraints=constraints,
        invariants=req_invariants,
        source_span=_span("Customer submits order"),
        status=RequirementStatus.CLEAR,
    )
    return ExpectedBehaviourSpec(
        spec_id="spec-1",
        original_text_sha256=digest,
        normalized_text_sha256=digest,
        requirements=(req,),
        global_invariants=global_invariants,
    )


def _make_sequences() -> dict[str, TestSequence]:
    seq1 = TestSequence(
        sequence_id="seq-1",
        name="Order flow",
        steps=[
            TestStep(step_id="step-login", method="POST", path="/login", expected_status=200),
            TestStep(step_id="step-create", method="POST", path="/orders", expected_status=201),
            TestStep(step_id="step-get", method="GET", path="/orders/1", expected_status=200),
        ],
    )
    seq2 = TestSequence(
        sequence_id="seq-2",
        name="List flow",
        steps=[
            TestStep(step_id="step-list", method="GET", path="/orders", expected_status=200),
        ],
    )
    return {"seq-1": seq1, "seq-2": seq2}


def _make_valid_mapping() -> OracleMapping:
    return OracleMapping(
        spec_id="spec-1",
        bindings=(
            RequirementBinding(
                requirement_id="REQ-001",
                scopes=(
                    SequenceStepScope(
                        sequence_id="seq-1",
                        setup_step_ids=("step-login",),
                        target_step_ids=("step-create",),
                    ),
                ),
                setup_assertions=(
                    OracleAssertion(
                        assertion_id="asrt-setup-1",
                        requirement_id="REQ-001",
                        claim_ref="preconditions[0]",
                        sequence_id="seq-1",
                        step_id="step-login",
                        kind=AssertionKind.HTTP_STATUS,
                        expected=200,
                    ),
                ),
                target_assertions=(
                    OracleAssertion(
                        assertion_id="asrt-target-1",
                        requirement_id="REQ-001",
                        claim_ref="expected_outcomes[0]",
                        sequence_id="seq-1",
                        step_id="step-create",
                        kind=AssertionKind.HTTP_STATUS,
                        expected=201,
                    ),
                ),
            ),
        ),
    )


class TestOracleModels(unittest.TestCase):
    """Tests for frozen Oracle domain models and nested immutability."""

    def test_enums_and_context_defaults(self) -> None:
        self.assertEqual(OracleVerdictKind.PASS, "pass")
        self.assertEqual(ImplementationStatus.MISSING, "missing")
        self.assertEqual(AssertionKind.HTTP_STATUS, "http_status")
        ctx = EvaluationContext()
        self.assertIsNone(ctx.run_id)
        with self.assertRaises(ValueError):
            EvaluationContext(run_id="   ")

    def test_verification_report_freezes_counts_by_verdict(self) -> None:
        digest = hashlib.sha256(b"spec").hexdigest()
        caller_counts = {"pass": 1, "fail": 0}
        report = VerificationReport(
            report_id="rep-1",
            spec_id="spec-1",
            original_text_sha256=digest,
            normalized_text_sha256=digest,
            run_id="run-1",
            requirement_results=(),
            global_invariant_results=(),
            overall_verdict=OracleVerdictKind.PASS,
            counts_by_verdict=caller_counts,
        )
        caller_counts["pass"] = 999
        self.assertEqual(report.counts_by_verdict["pass"], 1)
        with self.assertRaises(TypeError):
            report.counts_by_verdict["pass"] = 2  # type: ignore[index]
        with self.assertRaises(FrozenInstanceError):
            report.overall_verdict = OracleVerdictKind.FAIL  # type: ignore[misc]

    def test_assertion_freezes_nested_expected_values(self) -> None:
        payload = {"nested": [{"id": 1}]}
        assertion = OracleAssertion(
            assertion_id="a-1",
            claim_ref="expected_outcomes[0]",
            sequence_id="seq-1",
            step_id="step-create",
            kind=AssertionKind.JSON_FIELD_EQUALS,
            json_path="data",
            expected=payload,
        )
        payload["nested"][0]["id"] = 999
        self.assertEqual(assertion.expected["nested"][0]["id"], 1)
        with self.assertRaises(TypeError):
            assertion.expected["nested"] = ()

    def test_assertion_rejects_redacted_literal(self) -> None:
        with self.assertRaises(ValueError):
            OracleAssertion(
                assertion_id="a-1",
                claim_ref="expected_outcomes[0]",
                sequence_id="seq-1",
                step_id="step-create",
                kind=AssertionKind.BODY_CONTAINS,
                expected="<REDACTED>",
            )
        with self.assertRaises(ValueError):
            OracleAssertion(
                assertion_id="a-2",
                claim_ref="expected_outcomes[0]",
                sequence_id="seq-1",
                step_id="step-create",
                kind=AssertionKind.JSON_FIELD_EQUALS,
                json_path="user",
                expected={"token": "<REDACTED>"},
            )

    def test_verification_report_rejects_mutable_list_fields(self) -> None:
        digest = hashlib.sha256(b"spec").hexdigest()
        with self.assertRaises(ValueError):
            VerificationReport(
                report_id="rep-2",
                spec_id="spec-1",
                original_text_sha256=digest,
                normalized_text_sha256=digest,
                run_id=None,
                requirement_results=(),
                global_invariant_results=(),
                overall_verdict=OracleVerdictKind.PASS,
                counts_by_verdict={"pass": 0},
                trace_sequence_ids=["seq-1"],  # type: ignore[arg-type]
            )


class TestOracleMappingValidator(unittest.TestCase):
    """Tests for validate_oracle_mapping structural, scope, and provenance rules."""

    def test_valid_mapping_passes(self) -> None:
        spec = _make_spec()
        sequences = _make_sequences()
        mapping = _make_valid_mapping()
        validate_oracle_mapping(mapping, spec, sequences)

    def test_invalid_spec_id_rejected(self) -> None:
        spec = _make_spec()
        sequences = _make_sequences()
        mapping = OracleMapping(spec_id="other-spec", bindings=_make_valid_mapping().bindings)
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(mapping, spec, sequences)

    def test_duplicate_ids_rejected(self) -> None:
        spec = _make_spec(
            outcomes=(_claim("Returns 201"), _claim("Returns id")),
        )
        sequences = _make_sequences()
        valid = _make_valid_mapping()
        # Duplicate requirement binding ID
        dup_binding = OracleMapping(
            spec_id="spec-1",
            bindings=(valid.bindings[0], valid.bindings[0]),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(dup_binding, spec, sequences)

        # Duplicate assertion ID
        dup_asrt = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=valid.bindings[0].scopes,
                    setup_assertions=valid.bindings[0].setup_assertions,
                    target_assertions=(
                        valid.bindings[0].target_assertions[0],
                        OracleAssertion(
                            assertion_id="asrt-target-1",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[1]",
                            sequence_id="seq-1",
                            step_id="step-create",
                            kind=AssertionKind.JSON_FIELD_EXISTS,
                            json_path="id",
                        ),
                    ),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(dup_asrt, spec, sequences)

    def test_missing_requirement_sequence_step_or_claim_rejected(self) -> None:
        spec = _make_spec()
        sequences = _make_sequences()

        # Unknown requirement
        bad_req = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-999",
                    scopes=(SequenceStepScope(sequence_id="seq-1", target_step_ids=("step-create",)),),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(bad_req, spec, sequences)

        # Unknown sequence
        bad_seq = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope(sequence_id="seq-missing", target_step_ids=("s1",)),),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(bad_seq, spec, sequences)

        # Unknown step
        bad_step = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope(sequence_id="seq-1", target_step_ids=("no-step",)),),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(bad_step, spec, sequences)

        # Out-of-range claim index
        bad_claim = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope(sequence_id="seq-1", target_step_ids=("step-create",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-1",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[5]",
                            sequence_id="seq-1",
                            step_id="step-create",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=201,
                        ),
                    ),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(bad_claim, spec, sequences)

    def test_non_authoritative_claim_rejected(self) -> None:
        spec = _make_spec(outcomes=(_claim("Probably returns 201", ProvenanceKind.INFERRED),))
        sequences = _make_sequences()
        mapping = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope(sequence_id="seq-1", target_step_ids=("step-create",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-1",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="step-create",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=201,
                        ),
                    ),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(mapping, spec, sequences)

    def test_invalid_claim_ref_syntax_rejected(self) -> None:
        spec = _make_spec()
        sequences = _make_sequences()
        for bad_ref in ("expected_outcomes[01]", "action[0]", "setup", "foo[0]"):
            mapping = OracleMapping(
                spec_id="spec-1",
                bindings=(
                    RequirementBinding(
                        requirement_id="REQ-001",
                        scopes=(SequenceStepScope(sequence_id="seq-1", target_step_ids=("step-create",)),),
                        target_assertions=(
                            OracleAssertion(
                                assertion_id="a-1",
                                requirement_id="REQ-001",
                                claim_ref=bad_ref,
                                sequence_id="seq-1",
                                step_id="step-create",
                                kind=AssertionKind.HTTP_STATUS,
                                expected=201,
                            ),
                        ),
                    ),
                ),
            )
            with self.assertRaises(OracleMappingValidationError):
                validate_oracle_mapping(mapping, spec, sequences)

    def test_setup_target_scope_violations_and_missing_setup_assertion_rejected(self) -> None:
        spec = _make_spec()
        sequences = _make_sequences()

        # Setup step without setup assertion
        no_setup_asrt = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(
                        SequenceStepScope(
                            sequence_id="seq-1",
                            setup_step_ids=("step-login",),
                            target_step_ids=("step-create",),
                        ),
                    ),
                    target_assertions=_make_valid_mapping().bindings[0].target_assertions,
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(no_setup_asrt, spec, sequences)

        # Target assertion pointing to setup step
        target_on_setup = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=_make_valid_mapping().bindings[0].scopes,
                    setup_assertions=_make_valid_mapping().bindings[0].setup_assertions,
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="asrt-target-1",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="step-login",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(target_on_setup, spec, sequences)

        # Setup step appearing after target step in sequence order
        inverted_order = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(
                        SequenceStepScope(
                            sequence_id="seq-1",
                            setup_step_ids=("step-get",),
                            target_step_ids=("step-create",),
                        ),
                    ),
                    setup_assertions=(
                        OracleAssertion(
                            assertion_id="asrt-setup-inv",
                            requirement_id="REQ-001",
                            claim_ref="preconditions[0]",
                            sequence_id="seq-1",
                            step_id="step-get",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                    target_assertions=_make_valid_mapping().bindings[0].target_assertions,
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(inverted_order, spec, sequences)

    def test_missing_authoritative_coverage_and_invalid_non_evaluable_rejected(self) -> None:
        spec = _make_spec(
            outcomes=(_claim("Returns 201"),),
            constraints=(_claim("Must include order_id"),),
        )
        sequences = _make_sequences()

        # Missing constraint coverage
        missing_cov = _make_valid_mapping()
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(missing_cov, spec, sequences)

        # Overlapping assertion and non_evaluable_claim_refs
        overlap = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=_make_valid_mapping().bindings[0].scopes,
                    setup_assertions=_make_valid_mapping().bindings[0].setup_assertions,
                    target_assertions=_make_valid_mapping().bindings[0].target_assertions,
                    non_evaluable_claim_refs=("expected_outcomes[0]", "constraints[0]"),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(overlap, spec, sequences)

        # Valid non_evaluable_claim_refs passes
        valid_non_eval = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=_make_valid_mapping().bindings[0].scopes,
                    setup_assertions=_make_valid_mapping().bindings[0].setup_assertions,
                    target_assertions=_make_valid_mapping().bindings[0].target_assertions,
                    non_evaluable_claim_refs=("constraints[0]",),
                ),
            ),
        )
        validate_oracle_mapping(valid_non_eval, spec, sequences)

    def test_requirement_and_global_invariant_validation(self) -> None:
        req_inv = Invariant(
            invariant_id="INV-1",
            description="Order ID must be returned",
            provenance=ProvenanceKind.EXPLICIT,
            evaluability=EvaluabilityKind.STRUCTURED_CANDIDATE,
            structured_condition="response.id != null",
            source_span=_span("Order ID must be returned"),
        )
        human_inv = Invariant(
            invariant_id="INV-2",
            description="System feels responsive",
            provenance=ProvenanceKind.EXPLICIT,
            evaluability=EvaluabilityKind.HUMAN_READABLE_ONLY,
            source_span=_span("System feels responsive"),
        )
        global_inv = Invariant(
            invariant_id="GINV-1",
            description="All order endpoints return JSON id",
            provenance=ProvenanceKind.EXPLICIT,
            evaluability=EvaluabilityKind.STRUCTURED_CANDIDATE,
            structured_condition="has(id)",
            source_span=_span("All order endpoints return JSON id"),
        )
        spec = _make_spec(req_invariants=(req_inv, human_inv), global_invariants=(global_inv,))
        sequences = _make_sequences()

        valid_mapping = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=_make_valid_mapping().bindings[0].scopes,
                    setup_assertions=_make_valid_mapping().bindings[0].setup_assertions,
                    target_assertions=(
                        _make_valid_mapping().bindings[0].target_assertions[0],
                        OracleAssertion(
                            assertion_id="asrt-inv-1",
                            requirement_id="REQ-001",
                            invariant_id="INV-1",
                            claim_ref="invariants[0]",
                            sequence_id="seq-1",
                            step_id="step-create",
                            kind=AssertionKind.JSON_FIELD_EXISTS,
                            json_path="id",
                        ),
                    ),
                ),
            ),
            global_invariant_bindings=(
                GlobalInvariantBinding(
                    invariant_id="GINV-1",
                    required_sequence_ids=("seq-1", "seq-2"),
                    assertions=(
                        OracleAssertion(
                            assertion_id="asrt-ginv-1",
                            invariant_id="GINV-1",
                            claim_ref="global_invariants[0]",
                            sequence_id="seq-1",
                            step_id="step-get",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                        OracleAssertion(
                            assertion_id="asrt-ginv-2",
                            invariant_id="GINV-1",
                            claim_ref="global_invariants[0]",
                            sequence_id="seq-2",
                            step_id="step-list",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                ),
            ),
        )
        validate_oracle_mapping(valid_mapping, spec, sequences)

        # Missing required sequence coverage in GlobalInvariantBinding
        incomplete_ginv = OracleMapping(
            spec_id="spec-1",
            bindings=valid_mapping.bindings,
            global_invariant_bindings=(
                GlobalInvariantBinding(
                    invariant_id="GINV-1",
                    required_sequence_ids=("seq-1", "seq-2"),
                    assertions=(valid_mapping.global_invariant_bindings[0].assertions[0],),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(incomplete_ginv, spec, sequences)

        # HUMAN_READABLE_ONLY invariant cannot carry assertions
        bad_human_inv = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=_make_valid_mapping().bindings[0].scopes,
                    setup_assertions=_make_valid_mapping().bindings[0].setup_assertions,
                    target_assertions=(
                        _make_valid_mapping().bindings[0].target_assertions[0],
                        OracleAssertion(
                            assertion_id="asrt-inv-human",
                            requirement_id="REQ-001",
                            invariant_id="INV-2",
                            claim_ref="invariants[1]",
                            sequence_id="seq-1",
                            step_id="step-create",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(bad_human_inv, spec, sequences)

    def test_contradictory_assertions_rejected(self) -> None:
        spec = _make_spec()
        sequences = _make_sequences()
        contradictory = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope(sequence_id="seq-1", target_step_ids=("step-create",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-1",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="step-create",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=201,
                        ),
                        OracleAssertion(
                            assertion_id="a-2",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="step-create",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                ),
            ),
        )
        with self.assertRaises(OracleMappingValidationError):
            validate_oracle_mapping(contradictory, spec, sequences)


if __name__ == "__main__":
    unittest.main()
