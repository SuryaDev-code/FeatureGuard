"""Unit tests for M10.8 / M10.8.1 deterministic diagnostic aggregation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import unittest

from fastapi.testclient import TestClient

from featureguard.code_intel import (
    aggregate_stage_diagnostics,
    classify_unresolved_call_syntax,
)
from featureguard.code_intel.diagnostic_summary import extract_unresolved_call_expr
from featureguard.dashboard import create_dashboard_app

_REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class _FakeDiag:
    diagnostic_id: str
    severity: str
    code: str
    message: str
    relative_path: str
    line: int | None = None


class TestDiagnosticAggregation(unittest.TestCase):
    def test_expression_extraction_and_lexical_classifications(self) -> None:
        # Embedded single quotes in subscripted attribute call
        sub_msg = "Call 'bucket['examples_set'].add(message)' is unresolved; inter-procedural flow stops at call site."
        self.assertEqual(
            extract_unresolved_call_expr(sub_msg),
            "bucket['examples_set'].add(message)",
        )
        self.assertEqual(classify_unresolved_call_syntax(sub_msg), "attribute_call_pattern")

        # Double quotes
        dq_msg = 'Call \'getattr(args, "x", None)\' is unresolved; inter-procedural flow stops at call site.'
        self.assertEqual(extract_unresolved_call_expr(dq_msg), 'getattr(args, "x", None)')
        self.assertEqual(classify_unresolved_call_syntax(dq_msg), "builtin_name_pattern")

        # Builtin and simple attribute calls
        self.assertEqual(
            classify_unresolved_call_syntax("Call 'int(ExitCode.OK)' is unresolved."),
            "builtin_name_pattern",
        )
        self.assertEqual(
            classify_unresolved_call_syntax("Call 'name.strip()' could not be statically resolved."),
            "attribute_call_pattern",
        )
        # Unclassified and malformed messages
        self.assertEqual(
            classify_unresolved_call_syntax("Call 'custom_helper()' is unresolved."),
            "unclassified_call_pattern",
        )
        self.assertIsNone(extract_unresolved_call_expr("Completely malformed diagnostic"))
        self.assertEqual(
            classify_unresolved_call_syntax("Completely malformed diagnostic"),
            "unclassified_call_pattern",
        )

    def test_distinct_builtins_attributes_unclassified_and_prominent_codes(self) -> None:
        diags = [
            _FakeDiag("d1", "warning", "UNRESOLVED_CALL_FLOW", "Call 'int(x)' is unresolved.", "a.py", 1),
            _FakeDiag("d2", "warning", "UNRESOLVED_CALL_FLOW", "Call 'set()' is unresolved.", "b.py", 2),
            _FakeDiag("d3", "warning", "UNRESOLVED_CALL_FLOW", "Call 'obj.run()' is unresolved.", "c.py", 3),
            _FakeDiag("d4", "warning", "UNRESOLVED_CALL_FLOW", "Call 'name.strip()' is unresolved.", "d.py", 4),
            _FakeDiag("d5", "warning", "UNRESOLVED_CALL_FLOW", "Call 'foo()' is unresolved.", "e.py", 5),
            _FakeDiag("d6", "warning", "UNRESOLVED_CALL_FLOW", "Call 'bar()' is unresolved.", "f.py", 6),
            _FakeDiag("d7", "warning", "LOOP_BOUNDED", "Loop 'For' modeled with bounded iteration assumption.", "a.py", 7),
            _FakeDiag("d8", "warning", "LOOP_BOUNDED", "Loop 'For' modeled with bounded iteration assumption.", "b.py", 8),
            _FakeDiag("d9", "warning", "FUNCTION_EXPR_LIMIT_EXCEEDED", "Expression limit reached in 'fn_a'.", "a.py", 10),
            _FakeDiag("d10", "warning", "FUNCTION_EXPR_LIMIT_EXCEEDED", "Expression limit reached in 'fn_a'.", "a.py", 11),
            _FakeDiag("d11", "warning", "FUNCTION_EXPR_LIMIT_EXCEEDED", "Expression limit reached in 'fn_b'.", "b.py", 12),
            _FakeDiag("d12", "warning", "MAX_PATHS_PER_ENTRY_EXCEEDED", "Representative path cap (32) reached for 'ep_1'.", "app.py", 20),
            _FakeDiag("d13", "warning", "FUNCTION_EXPANSION_LIMIT_EXCEEDED", "Expansion limit reached for 'ep_1'.", "app.py", 21),
            _FakeDiag("d14", "warning", "INTERPROC_DEPTH_EXCEEDED", "Interprocedural depth exceeded in 'fn_c'.", "c.py", 22),
        ]
        orig_snapshot = list(diags)

        s1 = aggregate_stage_diagnostics("data_flow", diags)
        s2 = aggregate_stage_diagnostics("data_flow", diags)

        self.assertEqual(diags, orig_snapshot)
        self.assertEqual(s1.to_dict(), s2.to_dict())
        self.assertEqual(s1.total_diagnostics, 14)
        self.assertEqual(sum(g.occurrence_count for g in s1.groups), 14)

        # All 4 limit codes are prominent and sorted ahead of non-prominent groups
        prominent_codes = {g.code for g in s1.groups if g.prominent}
        self.assertEqual(
            prominent_codes,
            {
                "FUNCTION_EXPR_LIMIT_EXCEEDED",
                "MAX_PATHS_PER_ENTRY_EXCEEDED",
                "FUNCTION_EXPANSION_LIMIT_EXCEEDED",
                "INTERPROC_DEPTH_EXCEEDED",
            },
        )
        self.assertTrue(all(g.prominent for g in s1.groups[:5]))

        # Distinct builtin names, attribute names, and unclassified expressions remain separate
        builtins = [g for g in s1.groups if g.classification == "builtin_name_pattern"]
        self.assertEqual(len(builtins), 2)
        attrs = [g for g in s1.groups if g.classification == "attribute_call_pattern"]
        self.assertEqual(len(attrs), 2)
        uncls = [g for g in s1.groups if g.classification == "unclassified_call_pattern"]
        self.assertEqual(len(uncls), 2)

    def test_affected_file_total_and_truncation_metadata(self) -> None:
        many_files = [
            _FakeDiag(
                f"f{i:03d}",
                "warning",
                "UNRESOLVED_CALL_FLOW",
                "Call 'int(x)' is unresolved.",
                f"pkg/mod_{i:03d}.py",
                1,
            )
            for i in range(40)
        ]
        summary = aggregate_stage_diagnostics("data_flow", many_files)
        self.assertEqual(summary.total_groups, 1)
        g = summary.groups[0]
        self.assertEqual(g.occurrence_count, 40)
        self.assertEqual(len(g.affected_files), 25)
        self.assertEqual(g.affected_file_total, 40)
        self.assertTrue(g.affected_files_truncated)
        d = g.to_dict()
        self.assertEqual(d["affected_file_total"], 40)
        self.assertTrue(d["affected_files_truncated"])

        # Small group is NOT marked truncated
        small = aggregate_stage_diagnostics("data_flow", many_files[:3])
        self.assertEqual(small.groups[0].affected_file_total, 3)
        self.assertFalse(small.groups[0].affected_files_truncated)

    def test_unknown_codes_high_severity_and_bounded_omission(self) -> None:
        unknown = [
            _FakeDiag("u1", "warning", "MYSTERY_CODE", "same text", "a.py", 1),
            _FakeDiag("u2", "warning", "MYSTERY_CODE", "same text", "a.py", 2),
        ]
        usum = aggregate_stage_diagnostics("data_flow", unknown)
        self.assertEqual(usum.total_groups, 2)

        errors = [
            _FakeDiag("e1", "error", "UNRESOLVED_CALL_FLOW", "Call 'int(a)' is unresolved.", "a.py", 1),
            _FakeDiag("e2", "error", "UNRESOLVED_CALL_FLOW", "Call 'int(b)' is unresolved.", "a.py", 2),
        ]
        esum = aggregate_stage_diagnostics("data_flow", errors)
        self.assertEqual(esum.total_groups, 2)
        self.assertTrue(all(g.prominent for g in esum.groups))

        cap_sum = aggregate_stage_diagnostics("data_flow", unknown + errors, max_groups=2)
        self.assertTrue(cap_sum.truncated)
        self.assertEqual(cap_sum.total_groups, 4)
        self.assertEqual(cap_sum.returned_groups, 2)
        self.assertEqual(cap_sum.omitted_groups, 2)

    def test_dashboard_deep_endpoint_exposes_summary_and_keeps_compat(self) -> None:
        app = create_dashboard_app(allowed_source_roots={"self": _REPO_ROOT / "src" / "featureguard"})
        client = TestClient(app)
        token = client.get("/api/health").json()["csrf_token"]
        res = client.post(
            "/api/code-intel/deep",
            json={"source_id": "self"},
            headers={"X-SpecTrace-CSRF": token},
        )
        self.assertEqual(res.status_code, 200)
        stages = {s["stage_id"]: s for s in res.json()["stages"]}
        df_diag = stages["data_flow"]["diagnostics"]
        self.assertEqual(df_diag["total"], 2000)
        self.assertIn("UNRESOLVED_CALL_FLOW", df_diag["counts_by_code"])
        self.assertIn("UNRESOLVED_CALL_FLOW", df_diag["examples"])
        summary = df_diag["summary"]
        self.assertEqual(summary["total_diagnostics"], 2000)
        self.assertTrue(summary["samples_are_bounded"])
        self.assertTrue(summary["groups"][0]["prominent"])
        self.assertEqual(
            summary["returned_groups"] + summary["omitted_groups"],
            summary["total_groups"],
        )

        # In exec_paths, both newly prominent M10.5 limit codes are marked prominent
        ep_groups = stages["exec_paths"]["diagnostics"]["summary"]["groups"]
        for code in ("FUNCTION_EXPANSION_LIMIT_EXCEEDED", "INTERPROC_DEPTH_EXCEEDED"):
            matched = [g for g in ep_groups if g["code"] == code]
            if matched:
                self.assertTrue(all(g["prominent"] for g in matched))


if __name__ == "__main__":
    unittest.main()
