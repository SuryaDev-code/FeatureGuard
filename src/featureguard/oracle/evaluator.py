"""Deterministic Independent Oracle evaluator for FeatureGuard (M4)."""

from collections.abc import Mapping
from dataclasses import dataclass
import math
from typing import Any
import uuid

from featureguard.models import ExecutionTrace, StepObservation, TestSequence
from featureguard.oracle.models import (
    AssertionKind,
    AssertionResult,
    EvaluationContext,
    EvidenceCitation,
    GlobalInvariantBinding,
    ImplementationStatus,
    InvariantVerificationResult,
    OracleAssertion,
    OracleMapping,
    OracleVerdictKind,
    RequirementBinding,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.oracle.validator import validate_oracle_mapping
from featureguard.requirements.models import (
    AtomicRequirement,
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    Invariant,
    ProvenanceKind,
    RequirementStatus,
)
from featureguard.requirements.validator import is_authoritative_claim
from featureguard.runner.variables import VariableExtractionError, _extract_json_path


_MAX_DETAIL_CHARS = 200
_AUTHORITATIVE_PROVENANCES = frozenset({ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED})


@dataclass(frozen=True)
class _SequenceExecutionState:
    sequence: TestSequence
    trace: ExecutionTrace | None
    complete: bool
    order_mismatch: bool
    valid_obs_by_step: Mapping[str, StepObservation]
    status_note: str


def _bound_detail(text: str) -> str:
    if len(text) <= _MAX_DETAIL_CHARS:
        return text
    return f"{text[: _MAX_DETAIL_CHARS - 3]}..."


def _contains_redacted(value: Any) -> bool:
    if isinstance(value, str):
        return "<REDACTED>" in value
    if isinstance(value, Mapping):
        return any(_contains_redacted(v) for v in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_contains_redacted(item) for item in value)
    return False


def _strict_equals(actual: Any, expected: Any) -> bool:
    """Compare JSON-compatible values without conflating bool and int."""
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    if isinstance(actual, Mapping) and isinstance(expected, Mapping):
        if set(actual.keys()) != set(expected.keys()):
            return False
        return all(_strict_equals(actual[k], expected[k]) for k in actual)
    if isinstance(actual, (list, tuple)) and isinstance(expected, (list, tuple)):
        if len(actual) != len(expected):
            return False
        return all(_strict_equals(a, e) for a, e in zip(actual, expected, strict=True))
    return actual == expected


def _assess_sequence_state(
    sequence: TestSequence,
    trace: ExecutionTrace | None,
) -> _SequenceExecutionState:
    if trace is None:
        return _SequenceExecutionState(
            sequence=sequence,
            trace=None,
            complete=False,
            order_mismatch=False,
            valid_obs_by_step={},
            status_note=f"Missing execution trace for sequence {sequence.sequence_id!r}.",
        )
    if trace.sequence_id != sequence.sequence_id:
        raise ValueError(
            f"ExecutionTrace.sequence_id {trace.sequence_id!r} does not match "
            f"TestSequence.sequence_id {sequence.sequence_id!r}."
        )

    expected_ids = [step.step_id for step in sequence.steps]
    observed_ids = [obs.step_id for obs in trace.observations]

    valid_obs: dict[str, StepObservation] = {}
    order_mismatch = False
    for idx, obs in enumerate(trace.observations):
        if idx >= len(expected_ids) or obs.step_id != expected_ids[idx]:
            order_mismatch = True
            break
        valid_obs[obs.step_id] = obs

    complete = (
        not trace.aborted
        and not order_mismatch
        and len(observed_ids) == len(expected_ids)
    )
    if order_mismatch:
        note = f"Trace observations for sequence {sequence.sequence_id!r} are out of order."
    elif trace.aborted:
        note = trace.abort_reason or f"Sequence {sequence.sequence_id!r} aborted."
    elif len(observed_ids) < len(expected_ids):
        note = (
            f"Sequence {sequence.sequence_id!r} is incomplete: "
            f"observed {len(observed_ids)} of {len(expected_ids)} steps."
        )
    else:
        note = "Sequence completed."

    return _SequenceExecutionState(
        sequence=sequence,
        trace=trace,
        complete=complete,
        order_mismatch=order_mismatch,
        valid_obs_by_step=valid_obs,
        status_note=note,
    )


def _resolve_json(json_path: str, response_body: Any) -> tuple[bool, Any, str | None]:
    try:
        value = _extract_json_path(json_path, response_body)
        return True, value, None
    except VariableExtractionError as exc:
        return False, None, str(exc)


def _json_type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (list, tuple)):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return type(value).__name__


def _compare_numeric(lhs: int | float, op: str, rhs: int | float) -> bool:
    if op == "eq":
        return lhs == rhs
    if op == "gt":
        return lhs > rhs
    if op == "gte":
        return lhs >= rhs
    if op == "lt":
        return lhs < rhs
    if op == "lte":
        return lhs <= rhs
    return False


def _evaluate_state_delta(
    assertion: OracleAssertion,
    state: _SequenceExecutionState,
    target_obs: StepObservation,
) -> AssertionResult:
    assert assertion.baseline_step_id is not None
    assert state.trace is not None
    base_obs = state.valid_obs_by_step.get(assertion.baseline_step_id)
    if base_obs is None:
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
            reason=f"Baseline step {assertion.baseline_step_id!r} observation is missing.",
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=assertion.step_id,
                aborted=state.trace.aborted,
                detail=_bound_detail(f"missing baseline_step_id={assertion.baseline_step_id!r}"),
            ),
        )
    expected_ids = [s.step_id for s in state.sequence.steps]
    if expected_ids.index(assertion.baseline_step_id) >= expected_ids.index(assertion.step_id):
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
            reason=(
                f"Baseline step {assertion.baseline_step_id!r} must precede target step {assertion.step_id!r}."
            ),
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=assertion.step_id,
                aborted=state.trace.aborted,
                detail="invalid baseline/target ordering",
            ),
        )
    if assertion.var_name is not None:
        if assertion.var_name not in base_obs.extracted_vars or assertion.var_name not in target_obs.extracted_vars:
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
                reason=f"Extracted variable {assertion.var_name!r} missing from baseline or target step.",
                evidence=EvidenceCitation(
                    sequence_id=assertion.sequence_id,
                    step_id=assertion.step_id,
                    status_code=target_obs.status_code,
                    aborted=state.trace.aborted,
                    detail=_bound_detail(f"delta var={assertion.var_name!r} missing"),
                ),
            )
        before_val = base_obs.extracted_vars[assertion.var_name]
        after_val = target_obs.extracted_vars[assertion.var_name]
    else:
        assert assertion.json_path is not None
        ok_b, before_val, _ = _resolve_json(assertion.json_path, base_obs.response_body)
        ok_t, after_val, _ = _resolve_json(assertion.json_path, target_obs.response_body)
        if not ok_b or not ok_t:
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
                reason=f"JSON path {assertion.json_path!r} missing from baseline or target step.",
                evidence=EvidenceCitation(
                    sequence_id=assertion.sequence_id,
                    step_id=assertion.step_id,
                    status_code=target_obs.status_code,
                    aborted=state.trace.aborted,
                    detail=_bound_detail(f"delta json_path={assertion.json_path!r} missing"),
                ),
            )
    if _contains_redacted(before_val) or _contains_redacted(after_val):
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
            reason="Redacted evidence observed; state delta cannot be verified.",
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=assertion.step_id,
                status_code=target_obs.status_code,
                aborted=state.trace.aborted,
                detail="delta contains <REDACTED>",
            ),
            redacted_placeholder_observed=True,
        )
    op = assertion.expected["op"]
    cite = EvidenceCitation(
        sequence_id=assertion.sequence_id,
        step_id=assertion.step_id,
        status_code=target_obs.status_code,
        aborted=state.trace.aborted,
        detail=_bound_detail(f"delta op={op} baseline={assertion.baseline_step_id}"),
    )
    if op == "changed":
        passed = not _strict_equals(before_val, after_val)
    elif op == "unchanged":
        passed = _strict_equals(before_val, after_val)
    else:
        if (
            isinstance(before_val, bool)
            or isinstance(after_val, bool)
            or not isinstance(before_val, (int, float))
            or not isinstance(after_val, (int, float))
            or not math.isfinite(before_val)
            or not math.isfinite(after_val)
        ):
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.FAIL,
                reason=f"STATE_DELTA_CHECK {op!r} requires finite numeric before/after values (not bool).",
                evidence=cite,
            )
        passed = after_val > before_val if op == "incremented" else after_val < before_val
    return AssertionResult(
        assertion_id=assertion.assertion_id,
        claim_ref=assertion.claim_ref,
        verdict=OracleVerdictKind.PASS if passed else OracleVerdictKind.FAIL,
        reason=(
            f"State delta check {op!r} passed."
            if passed
            else f"State delta check {op!r} failed."
        ),
        evidence=cite,
    )


def _evaluate_assertion_against_observation(
    assertion: OracleAssertion,
    obs: StepObservation,
    aborted: bool,
) -> AssertionResult:
    citation_base = EvidenceCitation(
        sequence_id=assertion.sequence_id,
        step_id=obs.step_id,
        status_code=obs.status_code,
        error=obs.error,
        aborted=aborted,
        detail=_bound_detail(f"status_code={obs.status_code}"),
    )

    if assertion.kind is AssertionKind.HTTP_STATUS:
        if obs.status_code == assertion.expected:
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.PASS,
                reason=f"Observed HTTP status {obs.status_code} matched expected {assertion.expected}.",
                evidence=citation_base,
            )
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.FAIL,
            reason=f"Observed HTTP status {obs.status_code}, expected {assertion.expected}.",
            evidence=citation_base,
        )

    if assertion.kind is AssertionKind.EXTRACTED_VAR_EXISTS:
        assert assertion.var_name is not None
        if assertion.var_name in obs.extracted_vars and obs.extracted_vars[assertion.var_name] is not None:
            redacted = obs.extracted_vars[assertion.var_name] == "<REDACTED>"
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.PASS,
                reason=f"Extracted variable {assertion.var_name!r} is present.",
                evidence=EvidenceCitation(
                    sequence_id=assertion.sequence_id,
                    step_id=obs.step_id,
                    status_code=obs.status_code,
                    error=obs.error,
                    aborted=aborted,
                    detail=_bound_detail(f"extracted_var {assertion.var_name!r} present"),
                ),
                redacted_placeholder_observed=redacted,
            )
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.FAIL,
            reason=f"Extracted variable {assertion.var_name!r} is missing or null.",
            evidence=citation_base,
        )

    if assertion.kind is AssertionKind.BODY_CONTAINS:
        if not isinstance(obs.response_body, str):
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.FAIL,
                reason="Response body is not a string; BODY_CONTAINS requires a string body.",
                evidence=EvidenceCitation(
                    sequence_id=assertion.sequence_id,
                    step_id=obs.step_id,
                    status_code=obs.status_code,
                    error=obs.error,
                    aborted=aborted,
                    detail=_bound_detail(
                        f"response_body type={type(obs.response_body).__name__}"
                    ),
                ),
            )
        if assertion.expected in obs.response_body:
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.PASS,
                reason="Response body contains expected text.",
                evidence=citation_base,
            )
        if "<REDACTED>" in obs.response_body:
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
                reason="Response body contains redacted content; BODY_CONTAINS cannot verify literal match.",
                evidence=EvidenceCitation(
                    sequence_id=assertion.sequence_id,
                    step_id=obs.step_id,
                    status_code=obs.status_code,
                    error=obs.error,
                    aborted=aborted,
                    detail="body contains <REDACTED>",
                ),
                redacted_placeholder_observed=True,
            )
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.FAIL,
            reason="Response body did not contain expected text.",
            evidence=citation_base,
        )

    if assertion.kind is AssertionKind.RESPONSE_HEADER_EQUALS:
        assert assertion.header_name is not None
        target_name = assertion.header_name.strip().lower()
        found_val: str | None = None
        for k, v in obs.response_headers.items():
            if str(k).strip().lower() == target_name:
                found_val = str(v)
                break
        if found_val is None:
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.FAIL,
                reason=f"Response header {assertion.header_name!r} is missing.",
                evidence=EvidenceCitation(
                    sequence_id=assertion.sequence_id,
                    step_id=obs.step_id,
                    status_code=obs.status_code,
                    error=obs.error,
                    aborted=aborted,
                    detail=_bound_detail(f"missing header={assertion.header_name!r}"),
                ),
            )
        if "<REDACTED>" in found_val:
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
                reason=f"Response header {assertion.header_name!r} is redacted; equality cannot be verified.",
                evidence=EvidenceCitation(
                    sequence_id=assertion.sequence_id,
                    step_id=obs.step_id,
                    status_code=obs.status_code,
                    error=obs.error,
                    aborted=aborted,
                    detail=_bound_detail(f"header={assertion.header_name!r} redacted"),
                ),
                redacted_placeholder_observed=True,
            )
        matched = found_val == assertion.expected
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.PASS if matched else OracleVerdictKind.FAIL,
            reason=(
                f"Response header {assertion.header_name!r} matched expected value."
                if matched
                else f"Response header {assertion.header_name!r} did not match expected value."
            ),
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=obs.step_id,
                status_code=obs.status_code,
                error=obs.error,
                aborted=aborted,
                detail=_bound_detail(f"header={assertion.header_name!r} matched={matched}"),
            ),
        )

    assert assertion.json_path is not None
    found, value, err_reason = _resolve_json(assertion.json_path, obs.response_body)
    if not found:
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.FAIL,
            reason=f"JSON path {assertion.json_path!r} not found: {err_reason}",
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=obs.step_id,
                status_code=obs.status_code,
                error=obs.error,
                aborted=aborted,
                detail=_bound_detail(f"missing json_path={assertion.json_path!r}"),
            ),
        )

    if assertion.kind is AssertionKind.JSON_FIELD_EXISTS:
        redacted = value == "<REDACTED>"
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.PASS,
            reason=f"JSON field {assertion.json_path!r} exists.",
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=obs.step_id,
                status_code=obs.status_code,
                error=obs.error,
                aborted=aborted,
                detail=_bound_detail(
                    f"json_path={assertion.json_path!r} present (type={type(value).__name__})"
                ),
            ),
            redacted_placeholder_observed=redacted,
        )

    if assertion.kind is AssertionKind.JSON_FIELD_NOT_EMPTY:
        if value == "<REDACTED>":
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.PASS,
                reason=f"JSON field {assertion.json_path!r} is present (redacted value).",
                evidence=citation_base,
                redacted_placeholder_observed=True,
            )
        is_non_empty = False
        if isinstance(value, str):
            is_non_empty = bool(value.strip())
        elif isinstance(value, (list, dict, tuple, Mapping)):
            is_non_empty = len(value) > 0
        if is_non_empty:
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.PASS,
                reason=f"JSON field {assertion.json_path!r} is non-empty.",
                evidence=citation_base,
            )
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.FAIL,
            reason=f"JSON field {assertion.json_path!r} is null or empty (type={type(value).__name__}).",
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=obs.step_id,
                status_code=obs.status_code,
                error=obs.error,
                aborted=aborted,
                detail=_bound_detail(
                    f"json_path={assertion.json_path!r} empty/null ({type(value).__name__})"
                ),
            ),
        )

    if assertion.kind is AssertionKind.JSON_FIELD_TYPE:
        actual_type = _json_type_name(value)
        matched = actual_type == assertion.expected or (
            assertion.expected == "number" and actual_type == "integer"
        )
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.PASS if matched else OracleVerdictKind.FAIL,
            reason=(
                f"JSON field {assertion.json_path!r} has expected type {assertion.expected!r}."
                if matched
                else f"JSON field {assertion.json_path!r} has type {actual_type!r}, expected {assertion.expected!r}."
            ),
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=obs.step_id,
                status_code=obs.status_code,
                error=obs.error,
                aborted=aborted,
                detail=_bound_detail(f"json_path={assertion.json_path!r} type={actual_type}"),
            ),
        )

    if assertion.kind is AssertionKind.NUMERIC_COMPARE:
        if _contains_redacted(value):
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
                reason=f"JSON field {assertion.json_path!r} is redacted; numeric comparison cannot be verified.",
                evidence=citation_base,
                redacted_placeholder_observed=True,
            )
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.FAIL,
                reason=f"JSON field {assertion.json_path!r} is not a finite number (type={_json_type_name(value)}).",
                evidence=citation_base,
            )
        op = assertion.expected["op"]
        rhs = assertion.expected["value"]
        passed = _compare_numeric(value, op, rhs)
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.PASS if passed else OracleVerdictKind.FAIL,
            reason=(
                f"JSON field {assertion.json_path!r} satisfied {op} {rhs}."
                if passed
                else f"JSON field {assertion.json_path!r} failed {op} {rhs}."
            ),
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=obs.step_id,
                status_code=obs.status_code,
                error=obs.error,
                aborted=aborted,
                detail=_bound_detail(f"json_path={assertion.json_path!r} {op} {rhs} -> {passed}"),
            ),
        )

    if assertion.kind is AssertionKind.LIST_LENGTH:
        if not isinstance(value, (list, tuple)):
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.FAIL,
                reason=f"JSON field {assertion.json_path!r} is not a JSON array (type={_json_type_name(value)}).",
                evidence=citation_base,
            )
        op = assertion.expected["op"]
        rhs = assertion.expected["value"]
        actual_len = len(value)
        passed = _compare_numeric(actual_len, op, rhs)
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.PASS if passed else OracleVerdictKind.FAIL,
            reason=(
                f"JSON array {assertion.json_path!r} length {actual_len} satisfied {op} {rhs}."
                if passed
                else f"JSON array {assertion.json_path!r} length {actual_len} failed {op} {rhs}."
            ),
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=obs.step_id,
                status_code=obs.status_code,
                error=obs.error,
                aborted=aborted,
                detail=_bound_detail(f"json_path={assertion.json_path!r} len={actual_len} {op} {rhs}"),
            ),
        )

    if assertion.kind is AssertionKind.JSON_FIELD_NOT_EQUALS:
        if _contains_redacted(value):
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
                reason=(
                    f"JSON field {assertion.json_path!r} contains redacted evidence; "
                    "inequality cannot be verified."
                ),
                evidence=citation_base,
                redacted_placeholder_observed=True,
            )
        if not _strict_equals(value, assertion.expected):
            return AssertionResult(
                assertion_id=assertion.assertion_id,
                claim_ref=assertion.claim_ref,
                verdict=OracleVerdictKind.PASS,
                reason=f"JSON field {assertion.json_path!r} differed from disallowed value.",
                evidence=citation_base,
            )
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.FAIL,
            reason=f"JSON field {assertion.json_path!r} matched disallowed value.",
            evidence=citation_base,
        )

    # JSON_FIELD_EQUALS
    if _contains_redacted(value):
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
            reason=(
                f"JSON field {assertion.json_path!r} contains redacted evidence; "
                "literal equality cannot be verified."
            ),
            evidence=citation_base,
            redacted_placeholder_observed=True,
        )
    if _strict_equals(value, assertion.expected):
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.PASS,
            reason=f"JSON field {assertion.json_path!r} matched expected value.",
            evidence=citation_base,
        )
    return AssertionResult(
        assertion_id=assertion.assertion_id,
        claim_ref=assertion.claim_ref,
        verdict=OracleVerdictKind.FAIL,
        reason=f"JSON field {assertion.json_path!r} did not match expected value.",
        evidence=EvidenceCitation(
            sequence_id=assertion.sequence_id,
            step_id=obs.step_id,
            status_code=obs.status_code,
            error=obs.error,
            aborted=aborted,
            detail=_bound_detail(
                f"json_path={assertion.json_path!r} mismatch (type={type(value).__name__})"
            ),
        ),
    )


def _evaluate_assertion(
    assertion: OracleAssertion,
    seq_states: Mapping[str, _SequenceExecutionState],
) -> AssertionResult:
    state = seq_states[assertion.sequence_id]
    if state.trace is None:
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
            reason=state.status_note,
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=assertion.step_id,
                detail=_bound_detail(state.status_note),
            ),
        )

    obs = state.valid_obs_by_step.get(assertion.step_id)
    if obs is None:
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
            reason=(
                f"Step {assertion.step_id!r} in sequence {assertion.sequence_id!r} "
                f"was not observed in valid order ({state.status_note})."
            ),
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=assertion.step_id,
                aborted=state.trace.aborted,
                error=state.trace.abort_reason,
                detail=_bound_detail(state.status_note),
            ),
        )

    if obs.status_code is None:
        return AssertionResult(
            assertion_id=assertion.assertion_id,
            claim_ref=assertion.claim_ref,
            verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
            reason=(
                f"Step {assertion.step_id!r} did not produce an HTTP response "
                f"({obs.error or 'transport or runner error'})."
            ),
            evidence=EvidenceCitation(
                sequence_id=assertion.sequence_id,
                step_id=obs.step_id,
                status_code=None,
                error=obs.error,
                aborted=state.trace.aborted,
                detail=_bound_detail(obs.error or "no HTTP status"),
            ),
        )

    if assertion.kind is AssertionKind.STATE_DELTA_CHECK:
        return _evaluate_state_delta(assertion, state, obs)

    return _evaluate_assertion_against_observation(assertion, obs, state.trace.aborted)


def _evaluate_invariant(
    invariant: Invariant,
    requirement_id: str | None,
    mapped_assertions: tuple[OracleAssertion, ...],
    required_sequence_ids: tuple[str, ...],
    seq_states: Mapping[str, _SequenceExecutionState],
) -> InvariantVerificationResult:
    if invariant.provenance is ProvenanceKind.CONFLICTING:
        return InvariantVerificationResult(
            invariant_id=invariant.invariant_id,
            requirement_id=requirement_id,
            description=invariant.description,
            provenance=invariant.provenance,
            evaluability=invariant.evaluability,
            evaluation_basis="conflicting_provenance",
            verdict=OracleVerdictKind.BLOCKED_BY_SPEC,
            reason="Invariant has conflicting provenance and cannot be evaluated.",
        )

    if invariant.provenance not in _AUTHORITATIVE_PROVENANCES:
        return InvariantVerificationResult(
            invariant_id=invariant.invariant_id,
            requirement_id=requirement_id,
            description=invariant.description,
            provenance=invariant.provenance,
            evaluability=invariant.evaluability,
            evaluation_basis="non_authoritative_provenance",
            verdict=OracleVerdictKind.NOT_EVALUABLE,
            reason=f"Invariant provenance {invariant.provenance.value!r} is non-authoritative.",
        )

    if invariant.evaluability in {
        EvaluabilityKind.HUMAN_READABLE_ONLY,
        EvaluabilityKind.NOT_EVALUABLE_YET,
    }:
        return InvariantVerificationResult(
            invariant_id=invariant.invariant_id,
            requirement_id=requirement_id,
            description=invariant.description,
            provenance=invariant.provenance,
            evaluability=invariant.evaluability,
            evaluation_basis=invariant.evaluability.value,
            verdict=OracleVerdictKind.NOT_EVALUABLE,
            reason=f"Invariant is {invariant.evaluability.value} and cannot be evaluated automatically.",
        )

    if not mapped_assertions:
        return InvariantVerificationResult(
            invariant_id=invariant.invariant_id,
            requirement_id=requirement_id,
            description=invariant.description,
            provenance=invariant.provenance,
            evaluability=invariant.evaluability,
            evaluation_basis="unparsed_structured_condition",
            verdict=OracleVerdictKind.NOT_EVALUABLE,
            reason=(
                "STRUCTURED_CANDIDATE invariant has no explicitly mapped OracleAssertions; "
                "structured_condition is not parsed or executed."
            ),
        )

    results = tuple(_evaluate_assertion(a, seq_states) for a in mapped_assertions)
    incomplete_seqs = [
        seq_id for seq_id in required_sequence_ids if not seq_states[seq_id].complete
    ]

    if any(r.verdict is OracleVerdictKind.FAIL for r in results):
        verdict = OracleVerdictKind.FAIL
        reason = "One or more explicitly mapped invariant assertions failed."
    elif incomplete_seqs or any(r.verdict is OracleVerdictKind.INSUFFICIENT_EVIDENCE for r in results):
        verdict = OracleVerdictKind.INSUFFICIENT_EVIDENCE
        reason = (
            f"Incomplete required sequences {incomplete_seqs} or insufficient assertion evidence."
            if incomplete_seqs
            else "Insufficient runtime evidence to evaluate invariant assertions."
        )
    else:
        verdict = OracleVerdictKind.PASS
        reason = "All explicitly mapped invariant assertions passed (structured_condition not parsed)."

    return InvariantVerificationResult(
        invariant_id=invariant.invariant_id,
        requirement_id=requirement_id,
        description=invariant.description,
        provenance=invariant.provenance,
        evaluability=invariant.evaluability,
        evaluation_basis="explicit_oracle_assertions",
        verdict=verdict,
        assertion_results=results,
        reason=reason,
    )


def _count_claim_authorities(req: AtomicRequirement) -> tuple[int, int]:
    claims = [req.action, *req.preconditions, *req.expected_outcomes, *req.constraints]
    if req.actor is not None:
        claims.append(req.actor)
    auth = sum(1 for c in claims if is_authoritative_claim(c))
    return auth, len(claims) - auth


def _authoritative_outcome_and_constraint_refs(req: AtomicRequirement) -> set[str]:
    refs = {
        f"expected_outcomes[{idx}]"
        for idx, c in enumerate(req.expected_outcomes)
        if is_authoritative_claim(c)
    }
    refs |= {
        f"constraints[{idx}]"
        for idx, c in enumerate(req.constraints)
        if is_authoritative_claim(c)
    }
    return refs


def _implementation_status_for_verdict(
    verdict: OracleVerdictKind,
    *,
    passed_count: int = 0,
    failed_count: int = 0,
) -> ImplementationStatus:
    if verdict is OracleVerdictKind.PASS:
        return ImplementationStatus.IMPLEMENTED
    if verdict is OracleVerdictKind.FAIL:
        if failed_count > 0 and passed_count == 0:
            return ImplementationStatus.MISSING
        return ImplementationStatus.PARTIALLY_IMPLEMENTED
    return ImplementationStatus.UNVERIFIED


def _evaluate_requirement(
    req: AtomicRequirement,
    binding: RequirementBinding | None,
    seq_states: Mapping[str, _SequenceExecutionState],
) -> RequirementVerificationResult:
    auth_count, non_auth_count = _count_claim_authorities(req)
    required_refs = _authoritative_outcome_and_constraint_refs(req)

    if req.status in {RequirementStatus.CONFLICTING, RequirementStatus.NEEDS_CLARIFICATION} or req.ambiguities:
        return RequirementVerificationResult(
            requirement_id=req.requirement_id,
            title=req.title,
            spec_status=req.status,
            verdict=OracleVerdictKind.BLOCKED_BY_SPEC,
            implementation_status=ImplementationStatus.UNVERIFIED,
            authoritative_claim_count=auth_count,
            non_authoritative_claim_count=non_auth_count,
            unmapped_authoritative_claims=tuple(sorted(required_refs)),
            summary=f"Requirement is {req.status.value} and blocked pending specification resolution.",
        )

    if binding is None:
        return RequirementVerificationResult(
            requirement_id=req.requirement_id,
            title=req.title,
            spec_status=req.status,
            verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
            implementation_status=ImplementationStatus.UNVERIFIED,
            authoritative_claim_count=auth_count,
            non_authoritative_claim_count=non_auth_count,
            unmapped_authoritative_claims=tuple(sorted(required_refs)),
            summary="No RequirementBinding was provided for this requirement.",
        )

    setup_results = tuple(_evaluate_assertion(a, seq_states) for a in binding.setup_assertions)
    blocked_sequences: dict[str, str] = {}
    for res, asrt in zip(setup_results, binding.setup_assertions, strict=True):
        if res.verdict is not OracleVerdictKind.PASS and asrt.sequence_id not in blocked_sequences:
            blocked_sequences[asrt.sequence_id] = (
                f"Blocked by setup assertion {asrt.assertion_id!r} ({res.verdict.value}): {res.reason}"
            )

    target_results: list[AssertionResult] = []
    inv_assertions_by_id: dict[str, list[OracleAssertion]] = {}
    for asrt in binding.target_assertions:
        if asrt.invariant_id is not None:
            inv_assertions_by_id.setdefault(asrt.invariant_id, []).append(asrt)
        if asrt.sequence_id in blocked_sequences:
            target_results.append(
                AssertionResult(
                    assertion_id=asrt.assertion_id,
                    claim_ref=asrt.claim_ref,
                    verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
                    reason=blocked_sequences[asrt.sequence_id],
                    evidence=EvidenceCitation(
                        sequence_id=asrt.sequence_id,
                        step_id=asrt.step_id,
                        detail=_bound_detail(blocked_sequences[asrt.sequence_id]),
                    ),
                )
            )
        else:
            target_results.append(_evaluate_assertion(asrt, seq_states))

    inv_results: list[InvariantVerificationResult] = []
    for inv in req.invariants:
        mapped = tuple(inv_assertions_by_id.get(inv.invariant_id, ()))
        if mapped and any(a.sequence_id in blocked_sequences for a in mapped):
            inv_results.append(
                InvariantVerificationResult(
                    invariant_id=inv.invariant_id,
                    requirement_id=req.requirement_id,
                    description=inv.description,
                    provenance=inv.provenance,
                    evaluability=inv.evaluability,
                    evaluation_basis="explicit_oracle_assertions",
                    verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
                    reason="Invariant evaluation blocked by failed or incomplete setup step.",
                )
            )
        else:
            inv_results.append(
                _evaluate_invariant(inv, req.requirement_id, mapped, (), seq_states)
            )

    if binding.require_precondition_coverage:
        required_refs = required_refs | {
            f"preconditions[{idx}]"
            for idx, c in enumerate(req.preconditions)
            if is_authoritative_claim(c)
        }
    attested_refs = {a.claim_ref for a in binding.attested_conditions}
    setup_refs = {a.claim_ref for a in binding.setup_assertions}
    covered_refs = (
        {a.claim_ref for a in binding.target_assertions}
        | set(binding.non_evaluable_claim_refs)
        | attested_refs
        | (setup_refs if binding.require_precondition_coverage else set())
    )
    unmapped = tuple(sorted(required_refs - covered_refs))

    if any(r.verdict is OracleVerdictKind.FAIL for r in target_results) or any(
        ir.verdict is OracleVerdictKind.FAIL for ir in inv_results
    ):
        verdict = OracleVerdictKind.FAIL
        summary = "One or more authoritative target or invariant assertions failed."
    elif (
        unmapped
        or any(r.verdict is OracleVerdictKind.INSUFFICIENT_EVIDENCE for r in target_results)
        or any(ir.verdict is OracleVerdictKind.INSUFFICIENT_EVIDENCE for ir in inv_results)
        or any(r.verdict is not OracleVerdictKind.PASS for r in setup_results)
    ):
        verdict = OracleVerdictKind.INSUFFICIENT_EVIDENCE
        summary = "Insufficient runtime evidence or incomplete setup/coverage."
    elif binding.non_evaluable_claim_refs and not target_results:
        verdict = OracleVerdictKind.NOT_EVALUABLE
        summary = "All authoritative claims for this requirement are marked non-evaluable."
    elif binding.non_evaluable_claim_refs:
        verdict = OracleVerdictKind.NOT_EVALUABLE
        summary = "Requirement contains authoritative claims marked non-evaluable in M4."
    else:
        verdict = OracleVerdictKind.PASS
        summary = "All authoritative target assertions passed."

    passed_count = sum(1 for r in target_results if r.verdict is OracleVerdictKind.PASS) + sum(
        1 for ir in inv_results if ir.verdict is OracleVerdictKind.PASS
    )
    failed_count = sum(1 for r in target_results if r.verdict is OracleVerdictKind.FAIL) + sum(
        1 for ir in inv_results if ir.verdict is OracleVerdictKind.FAIL
    )

    return RequirementVerificationResult(
        requirement_id=req.requirement_id,
        title=req.title,
        spec_status=req.status,
        verdict=verdict,
        implementation_status=_implementation_status_for_verdict(
            verdict,
            passed_count=passed_count,
            failed_count=failed_count,
        ),
        authoritative_claim_count=auth_count,
        non_authoritative_claim_count=non_auth_count,
        setup_assertion_results=tuple(setup_results),
        target_assertion_results=tuple(target_results),
        invariant_results=tuple(inv_results),
        unmapped_authoritative_claims=unmapped,
        summary=summary,
        attested_conditions=binding.attested_conditions,
    )


def evaluate_spec(
    spec: ExpectedBehaviourSpec,
    mapping: OracleMapping,
    sequences: Mapping[str, TestSequence],
    traces: Mapping[str, ExecutionTrace],
    context: EvaluationContext | None = None,
    *,
    report_id: str | None = None,
) -> VerificationReport:
    """Deterministically evaluate ExecutionTraces against an ExpectedBehaviourSpec."""
    validate_oracle_mapping(mapping, spec, sequences)

    for seq_key, trace in traces.items():
        if seq_key != trace.sequence_id:
            raise ValueError(
                f"Trace key {seq_key!r} does not match ExecutionTrace.sequence_id "
                f"{trace.sequence_id!r}."
            )
        if seq_key not in sequences:
            raise ValueError(
                f"Unknown sequence_id {seq_key!r} in traces: not present in sequences."
            )

    seq_states = {
        seq_id: _assess_sequence_state(seq, traces.get(seq_id))
        for seq_id, seq in sequences.items()
    }
    binding_by_req = {b.requirement_id: b for b in mapping.bindings}
    global_by_inv: dict[str, GlobalInvariantBinding] = {
        gb.invariant_id: gb for gb in mapping.global_invariant_bindings
    }

    req_results = tuple(
        _evaluate_requirement(req, binding_by_req.get(req.requirement_id), seq_states)
        for req in spec.requirements
    )

    global_inv_results: list[InvariantVerificationResult] = []
    for inv in spec.global_invariants:
        gb = global_by_inv.get(inv.invariant_id)
        mapped = gb.assertions if gb is not None else ()
        req_seqs = gb.required_sequence_ids if gb is not None else ()
        global_inv_results.append(
            _evaluate_invariant(inv, None, mapped, req_seqs, seq_states)
        )
    global_inv_tuple = tuple(global_inv_results)

    all_verdicts = [r.verdict for r in req_results] + [g.verdict for g in global_inv_tuple]
    counts = {kind.value: 0 for kind in OracleVerdictKind}
    for v in all_verdicts:
        counts[v.value] += 1

    if any(v is OracleVerdictKind.FAIL for v in all_verdicts):
        overall = OracleVerdictKind.FAIL
    elif any(v is OracleVerdictKind.INSUFFICIENT_EVIDENCE for v in all_verdicts):
        overall = OracleVerdictKind.INSUFFICIENT_EVIDENCE
    elif any(v is OracleVerdictKind.BLOCKED_BY_SPEC for v in all_verdicts):
        overall = OracleVerdictKind.BLOCKED_BY_SPEC
    elif any(v is OracleVerdictKind.NOT_EVALUABLE for v in all_verdicts):
        overall = OracleVerdictKind.NOT_EVALUABLE
    elif all_verdicts and all(v is OracleVerdictKind.PASS for v in all_verdicts):
        overall = OracleVerdictKind.PASS
    else:
        overall = OracleVerdictKind.NOT_EVALUABLE

    return VerificationReport(
        report_id=report_id or f"report-{uuid.uuid4().hex[:12]}",
        spec_id=spec.spec_id,
        original_text_sha256=spec.original_text_sha256,
        normalized_text_sha256=spec.normalized_text_sha256,
        run_id=context.run_id if context is not None else None,
        requirement_results=req_results,
        global_invariant_results=global_inv_tuple,
        overall_verdict=overall,
        counts_by_verdict=counts,
        trace_sequence_ids=tuple(sorted(traces.keys())),
    )
