"""Unit tests for M18.3 additive M4 AssertionKind extensions & header capture."""

from __future__ import annotations

import unittest

from featureguard.models import ExecutionTrace, StepObservation, TestSequence, TestStep
from featureguard.oracle.evaluator import _assess_sequence_state, _evaluate_assertion
from featureguard.oracle.models import AssertionKind, OracleAssertion, OracleVerdictKind
from featureguard.runner.executor import _safe_response_headers


def _eval_one(
    assertion: OracleAssertion,
    obs_list: list[StepObservation],
    steps: list[TestStep] | None = None,
) -> OracleVerdictKind:
    seq_steps = steps or [TestStep(step_id=o.step_id, method="GET", path="/x") for o in obs_list]
    seq = TestSequence(sequence_id=assertion.sequence_id, name="test", steps=seq_steps)
    trace = ExecutionTrace(sequence_id=assertion.sequence_id, observations=obs_list)
    state = _assess_sequence_state(seq, trace)
    return _evaluate_assertion(assertion, {assertion.sequence_id: state}).verdict


class TestM18AssertionDefinitions(unittest.TestCase):
    def test_invalid_definitions_rejected(self) -> None:
        # RESPONSE_HEADER_EQUALS forbids <REDACTED> and json_path
        with self.assertRaises(ValueError):
            OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.RESPONSE_HEADER_EQUALS, header_name="X-Test", expected="<REDACTED>")
        with self.assertRaises(ValueError):
            OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.RESPONSE_HEADER_EQUALS, json_path="$.a", header_name="X-Test", expected="ok")
        # NUMERIC_COMPARE rejects bool and NaN
        with self.assertRaises(ValueError):
            OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.NUMERIC_COMPARE, json_path="$.n", expected={"op": "gt", "value": True})
        with self.assertRaises(ValueError):
            OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.NUMERIC_COMPARE, json_path="$.n", expected={"op": "gt", "value": float("nan")})
        # LIST_LENGTH rejects negative and bool
        with self.assertRaises(ValueError):
            OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.LIST_LENGTH, json_path="$.items", expected={"op": "eq", "value": -1})
        with self.assertRaises(ValueError):
            OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.LIST_LENGTH, json_path="$.items", expected={"op": "eq", "value": False})
        # JSON_FIELD_TYPE rejects unknown type
        with self.assertRaises(ValueError):
            OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.JSON_FIELD_TYPE, json_path="$.x", expected="datetime")
        # STATE_DELTA_CHECK requires baseline != step_id and exactly one of json_path/var_name
        with self.assertRaises(ValueError):
            OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.STATE_DELTA_CHECK, baseline_step_id="s1", json_path="$.c", expected={"op": "changed"})
        with self.assertRaises(ValueError):
            OracleAssertion("a1", "c0", "S1", "s2", AssertionKind.STATE_DELTA_CHECK, baseline_step_id="s1", json_path="$.c", var_name="c", expected={"op": "changed"})


class TestM18AssertionEvaluation(unittest.TestCase):
    def test_json_field_not_equals_distinguishes_missing_from_null(self) -> None:
        obs_null = StepObservation("s1", "GET /x", status_code=200, response_body={"a": None})
        obs_missing = StepObservation("s1", "GET /x", status_code=200, response_body={})
        obs_val = StepObservation("s1", "GET /x", status_code=200, response_body={"a": "ok"})
        obs_red = StepObservation("s1", "GET /x", status_code=200, response_body={"a": "<REDACTED>"})
        ast_ne = OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.JSON_FIELD_NOT_EQUALS, json_path="$.a", expected="bad")
        self.assertEqual(_eval_one(ast_ne, [obs_val]), OracleVerdictKind.PASS)
        self.assertEqual(_eval_one(ast_ne, [obs_null]), OracleVerdictKind.PASS)
        self.assertEqual(_eval_one(ast_ne, [obs_missing]), OracleVerdictKind.FAIL)
        self.assertEqual(_eval_one(ast_ne, [obs_red]), OracleVerdictKind.INSUFFICIENT_EVIDENCE)

    def test_json_field_type_and_bool_vs_int(self) -> None:
        obs = StepObservation("s1", "GET /x", status_code=200, response_body={"b": True, "i": 3, "f": 1.5, "n": None})
        self.assertEqual(_eval_one(OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.JSON_FIELD_TYPE, json_path="$.b", expected="boolean"), [obs]), OracleVerdictKind.PASS)
        self.assertEqual(_eval_one(OracleAssertion("a2", "c0", "S1", "s1", AssertionKind.JSON_FIELD_TYPE, json_path="$.b", expected="integer"), [obs]), OracleVerdictKind.FAIL)
        self.assertEqual(_eval_one(OracleAssertion("a3", "c0", "S1", "s1", AssertionKind.JSON_FIELD_TYPE, json_path="$.i", expected="number"), [obs]), OracleVerdictKind.PASS)
        self.assertEqual(_eval_one(OracleAssertion("a4", "c0", "S1", "s1", AssertionKind.JSON_FIELD_TYPE, json_path="$.f", expected="integer"), [obs]), OracleVerdictKind.FAIL)
        self.assertEqual(_eval_one(OracleAssertion("a5", "c0", "S1", "s1", AssertionKind.JSON_FIELD_TYPE, json_path="$.n", expected="null"), [obs]), OracleVerdictKind.PASS)
        self.assertEqual(_eval_one(OracleAssertion("a6", "c0", "S1", "s1", AssertionKind.JSON_FIELD_TYPE, json_path="$.missing", expected="null"), [obs]), OracleVerdictKind.FAIL)

    def test_numeric_compare_and_list_length(self) -> None:
        obs = StepObservation("s1", "GET /x", status_code=200, response_body={"n": 10, "b": True, "items": [1, 2, 3], "obj": {}})
        self.assertEqual(_eval_one(OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.NUMERIC_COMPARE, json_path="$.n", expected={"op": "gte", "value": 10}), [obs]), OracleVerdictKind.PASS)
        self.assertEqual(_eval_one(OracleAssertion("a2", "c0", "S1", "s1", AssertionKind.NUMERIC_COMPARE, json_path="$.n", expected={"op": "gt", "value": 10}), [obs]), OracleVerdictKind.FAIL)
        self.assertEqual(_eval_one(OracleAssertion("a3", "c0", "S1", "s1", AssertionKind.NUMERIC_COMPARE, json_path="$.b", expected={"op": "gte", "value": 1}), [obs]), OracleVerdictKind.FAIL)
        self.assertEqual(_eval_one(OracleAssertion("a4", "c0", "S1", "s1", AssertionKind.LIST_LENGTH, json_path="$.items", expected={"op": "eq", "value": 3}), [obs]), OracleVerdictKind.PASS)
        self.assertEqual(_eval_one(OracleAssertion("a5", "c0", "S1", "s1", AssertionKind.LIST_LENGTH, json_path="$.obj", expected={"op": "eq", "value": 0}), [obs]), OracleVerdictKind.FAIL)

    def test_response_header_equals_case_insensitive_and_redacted(self) -> None:
        safe = _safe_response_headers(
            {"Content-Type": "application/json", "Authorization": "Bearer secret123", "X-Leak": "tok999"},
            sensitive_values={"tok999"},
            short_sensitive_values=set(),
        )
        self.assertEqual(safe["Authorization"], "<REDACTED>")
        self.assertEqual(safe["X-Leak"], "<REDACTED>")
        obs = StepObservation("s1", "GET /x", status_code=200, response_headers=safe)
        self.assertEqual(_eval_one(OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.RESPONSE_HEADER_EQUALS, header_name="content-type", expected="application/json"), [obs]), OracleVerdictKind.PASS)
        self.assertEqual(_eval_one(OracleAssertion("a2", "c0", "S1", "s1", AssertionKind.RESPONSE_HEADER_EQUALS, header_name="authorization", expected="Bearer secret123"), [obs]), OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        self.assertEqual(_eval_one(OracleAssertion("a3", "c0", "S1", "s1", AssertionKind.RESPONSE_HEADER_EQUALS, header_name="x-missing", expected="v"), [obs]), OracleVerdictKind.FAIL)

    def test_state_delta_check_ordering_and_redaction(self) -> None:
        o1 = StepObservation("s1", "GET /c", status_code=200, response_body={"count": 1}, extracted_vars={"c": 1})
        o2 = StepObservation("s2", "GET /c", status_code=200, response_body={"count": 2}, extracted_vars={"c": 2})
        self.assertEqual(_eval_one(OracleAssertion("a1", "c0", "S1", "s2", AssertionKind.STATE_DELTA_CHECK, baseline_step_id="s1", json_path="$.count", expected={"op": "incremented"}), [o1, o2]), OracleVerdictKind.PASS)
        self.assertEqual(_eval_one(OracleAssertion("a2", "c0", "S1", "s2", AssertionKind.STATE_DELTA_CHECK, baseline_step_id="s1", var_name="c", expected={"op": "changed"}), [o1, o2]), OracleVerdictKind.PASS)
        self.assertEqual(_eval_one(OracleAssertion("a3", "c0", "S1", "s2", AssertionKind.STATE_DELTA_CHECK, baseline_step_id="s1", var_name="c", expected={"op": "unchanged"}), [o1, o2]), OracleVerdictKind.FAIL)
        # Reversed ordering -> INSUFFICIENT_EVIDENCE
        self.assertEqual(_eval_one(OracleAssertion("a4", "c0", "S1", "s1", AssertionKind.STATE_DELTA_CHECK, baseline_step_id="s2", json_path="$.count", expected={"op": "changed"}), [o1, o2]), OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        # Missing baseline -> INSUFFICIENT_EVIDENCE
        self.assertEqual(_eval_one(OracleAssertion("a5", "c0", "S1", "s2", AssertionKind.STATE_DELTA_CHECK, baseline_step_id="s0", json_path="$.count", expected={"op": "changed"}), [o1, o2]), OracleVerdictKind.INSUFFICIENT_EVIDENCE)
        # Redacted -> INSUFFICIENT_EVIDENCE
        o2_red = StepObservation("s2", "GET /c", status_code=200, response_body={"count": "<REDACTED>"})
        self.assertEqual(_eval_one(OracleAssertion("a6", "c0", "S1", "s2", AssertionKind.STATE_DELTA_CHECK, baseline_step_id="s1", json_path="$.count", expected={"op": "changed"}), [o1, o2_red]), OracleVerdictKind.INSUFFICIENT_EVIDENCE)


if __name__ == "__main__":
    unittest.main()
