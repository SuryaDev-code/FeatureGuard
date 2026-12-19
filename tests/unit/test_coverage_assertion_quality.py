"""Unit tests for M18.4 deterministic assertion strength & weak-test analysis."""

from __future__ import annotations

import unittest

from featureguard.coverage import (
    AssertionStrength,
    CoverageLimits,
    WeakTestFindingKind,
    analyze_assertion_group,
    classify_assertion_strength,
)
from featureguard.oracle.models import AssertionKind, OracleAssertion


class TestAssertionStrengthClassification(unittest.TestCase):
    def test_all_existing_and_new_assertion_kinds(self) -> None:
        cases = [
            (OracleAssertion("a1", "c0", "S1", "s1", AssertionKind.HTTP_STATUS, requirement_id="R1", expected=200), AssertionStrength.WEAK),
            (OracleAssertion("a2", "c0", "S1", "s1", AssertionKind.JSON_FIELD_EXISTS, requirement_id="R1", json_path="$.id"), AssertionStrength.WEAK),
            (OracleAssertion("a3", "c0", "S1", "s1", AssertionKind.EXTRACTED_VAR_EXISTS, requirement_id="R1", var_name="id"), AssertionStrength.WEAK),
            (OracleAssertion("a4", "c0", "S1", "s1", AssertionKind.JSON_FIELD_NOT_EMPTY, requirement_id="R1", json_path="$.name"), AssertionStrength.MODERATE),
            (OracleAssertion("a5", "c0", "S1", "s1", AssertionKind.BODY_CONTAINS, requirement_id="R1", expected="ok"), AssertionStrength.WEAK),
            (OracleAssertion("a6", "c0", "S1", "s1", AssertionKind.BODY_CONTAINS, requirement_id="R1", expected="created"), AssertionStrength.MODERATE),
            (OracleAssertion("a7", "c0", "S1", "s1", AssertionKind.JSON_FIELD_TYPE, requirement_id="R1", json_path="$.age", expected="integer"), AssertionStrength.MODERATE),
            (OracleAssertion("a8", "c0", "S1", "s1", AssertionKind.JSON_FIELD_NOT_EQUALS, requirement_id="R1", json_path="$.status", expected="err"), AssertionStrength.MODERATE),
            (OracleAssertion("a9", "c0", "S1", "s1", AssertionKind.LIST_LENGTH, requirement_id="R1", json_path="$.items", expected={"op": "eq", "value": 2}), AssertionStrength.MODERATE),
            (OracleAssertion("a10", "c0", "S1", "s1", AssertionKind.RESPONSE_HEADER_EQUALS, requirement_id="R1", header_name="content-type", expected="application/json"), AssertionStrength.MODERATE),
            (OracleAssertion("a11", "c0", "S1", "s1", AssertionKind.JSON_FIELD_EQUALS, requirement_id="R1", json_path="$.status", expected="ok"), AssertionStrength.STRONG),
            (OracleAssertion("a12", "c0", "S1", "s1", AssertionKind.JSON_FIELD_EQUALS, requirement_id="R1", json_path="$.deleted_at", expected=None), AssertionStrength.MODERATE),
            (OracleAssertion("a13", "c0", "S1", "s1", AssertionKind.NUMERIC_COMPARE, requirement_id="R1", json_path="$.n", expected={"op": "gte", "value": 1}), AssertionStrength.STRONG),
        ]
        for assertion, expected in cases:
            res = classify_assertion_strength(assertion)
            self.assertEqual(res.strength, expected, assertion.assertion_id)
            self.assertTrue(res.advisory_only)

    def test_state_delta_depends_on_semantics_and_context(self) -> None:
        a_inc = OracleAssertion("d1", "c0", "S1", "s2", AssertionKind.STATE_DELTA_CHECK, requirement_id="R1", baseline_step_id="s1", json_path="$.count", expected={"op": "incremented"})
        a_chg = OracleAssertion("d2", "c0", "S1", "s2", AssertionKind.STATE_DELTA_CHECK, requirement_id="R1", baseline_step_id="s1", json_path="$.state", expected={"op": "changed"})
        a_unc = OracleAssertion("d3", "c0", "S1", "s2", AssertionKind.STATE_DELTA_CHECK, requirement_id="R1", baseline_step_id="s1", json_path="$.state", expected={"op": "unchanged"})
        self.assertEqual(classify_assertion_strength(a_inc).strength, AssertionStrength.STRONG)
        self.assertEqual(classify_assertion_strength(a_chg).strength, AssertionStrength.MODERATE)
        self.assertEqual(classify_assertion_strength(a_unc).strength, AssertionStrength.MODERATE)
        self.assertEqual(classify_assertion_strength(a_unc, claim_kind="idempotency").strength, AssertionStrength.STRONG)


class TestAssertionGroupAnalysis(unittest.TestCase):
    def test_superficial_accumulation_never_inflates_strength(self) -> None:
        many_weak = [
            OracleAssertion(f"w{i}", f"c{i}", "S1", "s1", AssertionKind.HTTP_STATUS, requirement_id="R1", expected=200)
            for i in range(10)
        ]
        analysis = analyze_assertion_group(many_weak, claim_kinds={"c0": "mutation"})
        self.assertEqual(analysis.total_assertions, 10)
        self.assertEqual(analysis.unique_semantic_count, 1)
        self.assertEqual(analysis.strongest, AssertionStrength.WEAK)
        self.assertEqual(analysis.strong_count, 0)
        self.assertEqual(len(analysis.redundant_assertion_ids), 9)
        kinds = {f.kind for f in analysis.findings}
        self.assertIn(WeakTestFindingKind.STATUS_ONLY, kinds)
        self.assertIn(WeakTestFindingKind.REDUNDANT_DUPLICATE, kinds)
        self.assertIn(WeakTestFindingKind.TOO_WEAK_FOR_CLAIM, kinds)

    def test_subsumed_unlinked_determinism_and_limits(self) -> None:
        a_eq = OracleAssertion("a_eq", "c0", "S1", "s1", AssertionKind.JSON_FIELD_EQUALS, requirement_id="R1", json_path="$.name", expected="Alice")
        a_ex = OracleAssertion("a_ex", "c0", "S1", "s1", AssertionKind.JSON_FIELD_EXISTS, json_path="$.name")
        r1 = analyze_assertion_group([a_ex, a_eq])
        r2 = analyze_assertion_group([a_eq, a_ex])
        self.assertEqual(r1, r2)
        kinds = {f.kind for f in r1.findings}
        self.assertIn(WeakTestFindingKind.SUBSUMED_ASSERTION, kinds)
        self.assertIn(WeakTestFindingKind.EXISTENCE_ONLY, kinds)
        self.assertIn(WeakTestFindingKind.UNLINKED_PROVENANCE, kinds)
        self.assertIn("a_ex", r1.redundant_assertion_ids)

        bounded = analyze_assertion_group([a_eq, a_ex], limits=CoverageLimits(max_claims=1))
        self.assertTrue(bounded.truncated)
        self.assertEqual(bounded.total_assertions, 1)


if __name__ == "__main__":
    unittest.main()
