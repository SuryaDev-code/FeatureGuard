"""Unit tests for the deterministic FeatureGuard Independent Oracle evaluator."""

import hashlib
import unittest

from featureguard.models import ExecutionTrace, StepObservation, TestSequence, TestStep
from featureguard.oracle import (
    AssertionKind,
    EvaluationContext,
    GlobalInvariantBinding,
    ImplementationStatus,
    OracleAssertion,
    OracleMapping,
    OracleVerdictKind,
    RequirementBinding,
    SequenceStepScope,
    evaluate_spec,
)
from featureguard.requirements.models import (
    AmbiguityFlag,
    AtomicRequirement,
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    Invariant,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)


def _span(text: str = "Requirement excerpt") -> SourceSpan:
    return SourceSpan(
        char_start=0,
        char_end=len(text),
        line_start=1,
        line_end=1,
        excerpt=text,
    )


def _claim(text: str, provenance: ProvenanceKind = ProvenanceKind.EXPLICIT) -> ProvenancedClaim:
    return ProvenancedClaim(
        text=text,
        provenance=provenance,
        source_span=_span(text) if provenance is ProvenanceKind.EXPLICIT else None,
    )


def _spec_single(
    *,
    outcomes: tuple[ProvenancedClaim, ...] | None = None,
    constraints: tuple[ProvenancedClaim, ...] = (),
    invariants: tuple[Invariant, ...] = (),
    global_invariants: tuple[Invariant, ...] = (),
    status: RequirementStatus = RequirementStatus.CLEAR,
    ambiguities: tuple[AmbiguityFlag, ...] = (),
) -> ExpectedBehaviourSpec:
    digest = hashlib.sha256(b"spec").hexdigest()
    req = AtomicRequirement(
        requirement_id="REQ-001",
        title="Create order",
        actor=_claim("Customer"),
        preconditions=(_claim("Authenticated"),),
        action=_claim("Submit order"),
        expected_outcomes=outcomes if outcomes is not None else (_claim("Returns 201"),),
        constraints=constraints,
        invariants=invariants,
        source_span=_span("Submit order"),
        status=status,
        ambiguities=ambiguities,
    )
    return ExpectedBehaviourSpec(
        spec_id="spec-1",
        original_text_sha256=digest,
        normalized_text_sha256=digest,
        requirements=(req,),
        global_invariants=global_invariants,
    )


def _sequences() -> dict[str, TestSequence]:
    return {
        "seq-1": TestSequence(
            sequence_id="seq-1",
            name="Order flow",
            steps=[
                TestStep(step_id="step-login", method="POST", path="/login", expected_status=200),
                TestStep(step_id="step-create", method="POST", path="/orders", expected_status=201),
            ],
        ),
        "seq-2": TestSequence(
            sequence_id="seq-2",
            name="List flow",
            steps=[
                TestStep(step_id="step-list", method="GET", path="/orders", expected_status=200),
            ],
        ),
    }


def _setup_ok_obs() -> StepObservation:
    return StepObservation(
        step_id="step-login",
        request_summary="POST /login",
        status_code=200,
        response_body={"token": "<REDACTED>"},
        extracted_vars={"auth_token": "<REDACTED>"},
        status_matched=True,
    )


class TestOracleEvaluator(unittest.TestCase):
    """Tests for deterministic assertion, invariant, requirement, and report evaluation."""

    def test_all_six_assertion_kinds_pass_and_ignore_status_matched(self) -> None:
        spec = _spec_single(
            outcomes=(
                _claim("Returns 201"),
                _claim("Has id"),
                _claim("Status is created"),
                _claim("Reference is non-empty"),
                _claim("Extracts order_id"),
            ),
        )
        seq = TestSequence(
            sequence_id="seq-text",
            name="Mixed checks",
            steps=[
                TestStep(step_id="s-json", method="POST", path="/orders", expected_status=500),
                TestStep(step_id="s-text", method="GET", path="/ping", expected_status=200),
            ],
        )
        mapping = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope(sequence_id="seq-text", target_step_ids=("s-json", "s-text")),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-1",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-text",
                            step_id="s-json",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=201,
                        ),
                        OracleAssertion(
                            assertion_id="a-2",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[1]",
                            sequence_id="seq-text",
                            step_id="s-json",
                            kind=AssertionKind.JSON_FIELD_EXISTS,
                            json_path="$.data.id",
                        ),
                        OracleAssertion(
                            assertion_id="a-3",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[2]",
                            sequence_id="seq-text",
                            step_id="s-json",
                            kind=AssertionKind.JSON_FIELD_EQUALS,
                            json_path="data.status",
                            expected="created",
                        ),
                        OracleAssertion(
                            assertion_id="a-4",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[3]",
                            sequence_id="seq-text",
                            step_id="s-json",
                            kind=AssertionKind.JSON_FIELD_NOT_EMPTY,
                            json_path="data.ref",
                        ),
                        OracleAssertion(
                            assertion_id="a-5",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[4]",
                            sequence_id="seq-text",
                            step_id="s-json",
                            kind=AssertionKind.EXTRACTED_VAR_EXISTS,
                            var_name="order_id",
                        ),
                        OracleAssertion(
                            assertion_id="a-6",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-text",
                            step_id="s-text",
                            kind=AssertionKind.BODY_CONTAINS,
                            expected="pong",
                        ),
                    ),
                ),
            ),
        )
        # Note status_matched=False on s-json (Runner expected 500, target returned 201).
        # Oracle must evaluate HTTP_STATUS=201 and PASS, ignoring status_matched.
        trace = ExecutionTrace(
            sequence_id="seq-text",
            observations=[
                StepObservation(
                    step_id="s-json",
                    request_summary="POST /orders",
                    status_code=201,
                    response_body={"data": {"id": None, "status": "created", "ref": "ORD-1"}},
                    extracted_vars={"order_id": "ORD-1"},
                    error="Expected status 500, got 201.",
                    status_matched=False,
                ),
                StepObservation(
                    step_id="s-text",
                    request_summary="GET /ping",
                    status_code=200,
                    response_body="service pong ok",
                    status_matched=True,
                ),
            ],
            aborted=False,
        )
        report = evaluate_spec(
            spec,
            mapping,
            {"seq-text": seq},
            {"seq-text": trace},
            EvaluationContext(run_id="run-42"),
            report_id="rep-1",
        )
        self.assertEqual(report.overall_verdict, OracleVerdictKind.PASS)
        self.assertEqual(report.run_id, "run-42")
        self.assertEqual(report.requirement_results[0].implementation_status, ImplementationStatus.IMPLEMENTED)
        self.assertTrue(all(r.verdict is OracleVerdictKind.PASS for r in report.requirement_results[0].target_assertion_results))

    def test_missing_vs_present_null_and_not_empty_rules(self) -> None:
        spec = _spec_single(
            outcomes=(_claim("Has optional"), _claim("Non-empty name"), _claim("Body text")),
        )
        seq = TestSequence(
            sequence_id="seq-1",
            name="Null checks",
            steps=[TestStep(step_id="s1", method="GET", path="/item")],
        )
        mapping = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope(sequence_id="seq-1", target_step_ids=("s1",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-exists-null",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.JSON_FIELD_EXISTS,
                            json_path="deleted_at",
                        ),
                        OracleAssertion(
                            assertion_id="a-not-empty-ws",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[1]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.JSON_FIELD_NOT_EMPTY,
                            json_path="name",
                        ),
                        OracleAssertion(
                            assertion_id="a-body-dict",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[2]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.BODY_CONTAINS,
                            expected="deleted_at",
                        ),
                    ),
                ),
            ),
        )
        trace = ExecutionTrace(
            sequence_id="seq-1",
            observations=[
                StepObservation(
                    step_id="s1",
                    request_summary="GET /item",
                    status_code=200,
                    response_body={"deleted_at": None, "name": "   "},
                )
            ],
        )
        report = evaluate_spec(spec, mapping, {"seq-1": seq}, {"seq-1": trace})
        results = {r.assertion_id: r for r in report.requirement_results[0].target_assertion_results}
        self.assertEqual(results["a-exists-null"].verdict, OracleVerdictKind.PASS)
        self.assertEqual(results["a-not-empty-ws"].verdict, OracleVerdictKind.FAIL)
        self.assertEqual(results["a-body-dict"].verdict, OracleVerdictKind.FAIL)
        self.assertEqual(report.overall_verdict, OracleVerdictKind.FAIL)
        self.assertEqual(
            report.requirement_results[0].implementation_status,
            ImplementationStatus.PARTIALLY_IMPLEMENTED,
        )

    def test_redacted_evidence_handling_and_no_secret_leakage(self) -> None:
        spec = _spec_single(
            outcomes=(_claim("Token exists"), _claim("Token equals literal")),
        )
        seq = TestSequence(
            sequence_id="seq-1",
            name="Auth",
            steps=[TestStep(step_id="s1", method="POST", path="/login")],
        )
        mapping = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope(sequence_id="seq-1", target_step_ids=("s1",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-var",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.EXTRACTED_VAR_EXISTS,
                            var_name="auth_token",
                        ),
                        OracleAssertion(
                            assertion_id="a-eq",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[1]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.JSON_FIELD_EQUALS,
                            json_path="token",
                            expected="some-expected-val",
                        ),
                    ),
                ),
            ),
        )
        trace = ExecutionTrace(
            sequence_id="seq-1",
            observations=[
                StepObservation(
                    step_id="s1",
                    request_summary="POST /login",
                    status_code=200,
                    response_body={"token": "<REDACTED>"},
                    extracted_vars={"auth_token": "<REDACTED>"},
                )
            ],
        )
        report = evaluate_spec(spec, mapping, {"seq-1": seq}, {"seq-1": trace})
        results = {r.assertion_id: r for r in report.requirement_results[0].target_assertion_results}
        self.assertEqual(results["a-var"].verdict, OracleVerdictKind.PASS)
        self.assertTrue(results["a-var"].redacted_placeholder_observed)
        self.assertEqual(results["a-eq"].verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        self.assertTrue(results["a-eq"].redacted_placeholder_observed)
        self.assertEqual(report.overall_verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        self.assertEqual(report.requirement_results[0].implementation_status, ImplementationStatus.UNVERIFIED)

    def test_transport_error_aborted_trace_and_reordered_observations(self) -> None:
        spec = _spec_single()
        sequences = _sequences()
        mapping = OracleMapping(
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
                            assertion_id="a-setup",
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
                            assertion_id="a-target",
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

        # 1. Transport failure on target step -> INSUFFICIENT_EVIDENCE (not FAIL)
        transport_trace = ExecutionTrace(
            sequence_id="seq-1",
            observations=[
                _setup_ok_obs(),
                StepObservation(
                    step_id="step-create",
                    request_summary="POST /orders",
                    status_code=None,
                    error="Request timed out",
                    status_matched=None,
                ),
            ],
            aborted=True,
            abort_reason="Request timed out",
        )
        rep_transport = evaluate_spec(spec, mapping, sequences, {"seq-1": transport_trace})
        self.assertEqual(rep_transport.overall_verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        self.assertEqual(rep_transport.requirement_results[0].implementation_status, ImplementationStatus.UNVERIFIED)

        # 2. Reordered observations -> INSUFFICIENT_EVIDENCE
        reordered_trace = ExecutionTrace(
            sequence_id="seq-1",
            observations=[
                StepObservation(step_id="step-create", request_summary="POST /orders", status_code=201),
                _setup_ok_obs(),
            ],
            aborted=False,
        )
        rep_reordered = evaluate_spec(spec, mapping, sequences, {"seq-1": reordered_trace})
        self.assertEqual(rep_reordered.overall_verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)

    def test_setup_failure_blocks_downstream_target_without_blaming_target(self) -> None:
        spec = _spec_single()
        sequences = _sequences()
        mapping = OracleMapping(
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
                            assertion_id="a-setup",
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
                            assertion_id="a-target",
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
        # Setup returned 500; downstream target returned 401.
        trace = ExecutionTrace(
            sequence_id="seq-1",
            observations=[
                StepObservation(step_id="step-login", request_summary="POST /login", status_code=500),
                StepObservation(step_id="step-create", request_summary="POST /orders", status_code=401),
            ],
        )
        report = evaluate_spec(spec, mapping, sequences, {"seq-1": trace})
        req_res = report.requirement_results[0]
        self.assertEqual(req_res.setup_assertion_results[0].verdict, OracleVerdictKind.FAIL)
        self.assertEqual(req_res.target_assertion_results[0].verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        self.assertEqual(req_res.verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        self.assertEqual(req_res.implementation_status, ImplementationStatus.UNVERIFIED)

    def test_global_invariant_aggregation_and_non_evaluable_invariants(self) -> None:
        human_inv = Invariant(
            invariant_id="GINV-HUMAN",
            description="Responses feel fast",
            provenance=ProvenanceKind.EXPLICIT,
            evaluability=EvaluabilityKind.HUMAN_READABLE_ONLY,
            source_span=_span("Responses feel fast"),
        )
        structured_inv = Invariant(
            invariant_id="GINV-STRUCT",
            description="All order endpoints return 200/201",
            provenance=ProvenanceKind.EXPLICIT,
            evaluability=EvaluabilityKind.STRUCTURED_CANDIDATE,
            structured_condition="status in {200, 201}",
            source_span=_span("All order endpoints return 200/201"),
        )
        spec = _spec_single(global_invariants=(human_inv, structured_inv))
        sequences = _sequences()
        mapping = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope(sequence_id="seq-1", target_step_ids=("step-create",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-req",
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
            global_invariant_bindings=(
                GlobalInvariantBinding(
                    invariant_id="GINV-STRUCT",
                    required_sequence_ids=("seq-1", "seq-2"),
                    assertions=(
                        OracleAssertion(
                            assertion_id="a-g1",
                            invariant_id="GINV-STRUCT",
                            claim_ref="global_invariants[1]",
                            sequence_id="seq-1",
                            step_id="step-create",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=201,
                        ),
                        OracleAssertion(
                            assertion_id="a-g2",
                            invariant_id="GINV-STRUCT",
                            claim_ref="global_invariants[1]",
                            sequence_id="seq-2",
                            step_id="step-list",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                ),
            ),
        )
        trace1 = ExecutionTrace(
            sequence_id="seq-1",
            observations=[
                _setup_ok_obs(),
                StepObservation(step_id="step-create", request_summary="POST /orders", status_code=201),
            ],
        )
        # Missing seq-2 trace -> GINV-STRUCT must be INSUFFICIENT_EVIDENCE (not PASS)
        rep_partial = evaluate_spec(spec, mapping, sequences, {"seq-1": trace1})
        ginv_map = {g.invariant_id: g for g in rep_partial.global_invariant_results}
        self.assertEqual(ginv_map["GINV-HUMAN"].verdict, OracleVerdictKind.NOT_EVALUABLE)
        self.assertEqual(ginv_map["GINV-STRUCT"].verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        self.assertEqual(rep_partial.overall_verdict, OracleVerdictKind.INSUFFICIENT_EVIDENCE)

        # Complete seq-2 trace -> GINV-STRUCT PASS, GINV-HUMAN NOT_EVALUABLE, overall PASS
        trace2 = ExecutionTrace(
            sequence_id="seq-2",
            observations=[StepObservation(step_id="step-list", request_summary="GET /orders", status_code=200)],
        )
        rep_full = evaluate_spec(spec, mapping, sequences, {"seq-1": trace1, "seq-2": trace2})
        ginv_full = {g.invariant_id: g for g in rep_full.global_invariant_results}
        self.assertEqual(ginv_full["GINV-STRUCT"].verdict, OracleVerdictKind.PASS)
        self.assertEqual(ginv_full["GINV-STRUCT"].evaluation_basis, "explicit_oracle_assertions")
        self.assertEqual(rep_full.overall_verdict, OracleVerdictKind.NOT_EVALUABLE)
        self.assertEqual(rep_full.counts_by_verdict["not_evaluable"], 1)

        # Global invariant FAIL when seq-2 fails -> global invariant FAIL & overall FAIL
        trace2_fail = ExecutionTrace(
            sequence_id="seq-2",
            observations=[StepObservation(step_id="step-list", request_summary="GET /orders", status_code=500)],
        )
        rep_fail = evaluate_spec(spec, mapping, sequences, {"seq-1": trace1, "seq-2": trace2_fail})
        ginv_fail = {g.invariant_id: g for g in rep_fail.global_invariant_results}
        self.assertEqual(ginv_fail["GINV-STRUCT"].verdict, OracleVerdictKind.FAIL)
        self.assertEqual(rep_fail.overall_verdict, OracleVerdictKind.FAIL)

    def test_unknown_and_mismatched_trace_sequence_ids_rejected(self) -> None:
        spec = _spec_single()
        sequences = _sequences()
        mapping = OracleMapping(spec_id="spec-1", bindings=())

        with self.assertRaises(ValueError):
            evaluate_spec(
                spec,
                mapping,
                sequences,
                {"seq-unknown": ExecutionTrace(sequence_id="seq-unknown")},
            )

        with self.assertRaises(ValueError):
            evaluate_spec(
                spec,
                mapping,
                sequences,
                {"seq-1": ExecutionTrace(sequence_id="seq-2")},
            )

    def test_nested_redacted_json_equality_returns_insufficient_evidence(self) -> None:
        spec = _spec_single(outcomes=(_claim("Nested auth payload matches"),))
        seq = TestSequence(
            sequence_id="seq-1",
            name="Auth",
            steps=[TestStep(step_id="s1", method="GET", path="/me")],
        )
        mapping = OracleMapping(
            spec_id="spec-1",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope(sequence_id="seq-1", target_step_ids=("s1",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a-nested",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.JSON_FIELD_EQUALS,
                            json_path="auth",
                            expected={"token": "raw-secret"},
                        ),
                    ),
                ),
            ),
        )
        trace = ExecutionTrace(
            sequence_id="seq-1",
            observations=[
                StepObservation(
                    step_id="s1",
                    request_summary="GET /me",
                    status_code=200,
                    response_body={"auth": {"token": "<REDACTED>"}},
                )
            ],
        )
        report = evaluate_spec(spec, mapping, {"seq-1": seq}, {"seq-1": trace})
        self.assertEqual(
            report.requirement_results[0].target_assertion_results[0].verdict,
            OracleVerdictKind.INSUFFICIENT_EVIDENCE,
        )
        self.assertTrue(
            report.requirement_results[0].target_assertion_results[0].redacted_placeholder_observed
        )

    def test_blocked_by_spec_requirement(self) -> None:
        spec = _spec_single(
            status=RequirementStatus.NEEDS_CLARIFICATION,
            ambiguities=(AmbiguityFlag(code="AMB", message="Unclear", question_for_user="Which status?"),),
        )
        mapping = OracleMapping(spec_id="spec-1", bindings=())
        report = evaluate_spec(spec, mapping, {}, {})
        self.assertEqual(report.overall_verdict, OracleVerdictKind.BLOCKED_BY_SPEC)
        self.assertEqual(report.requirement_results[0].verdict, OracleVerdictKind.BLOCKED_BY_SPEC)
        self.assertEqual(report.requirement_results[0].implementation_status, ImplementationStatus.UNVERIFIED)


if __name__ == "__main__":
    unittest.main()
