"""Unit tests for M22.1 immutable binding mapping models and validation."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
import unittest

from featureguard.contracts import (
    BindingMappingRecord,
    MappingDecision,
    MappingDecisionKind,
    deserialize_binding_mapping,
    serialize_binding_mapping,
)

_H1 = "1" * 64
_H2 = "2" * 64
_H3 = "3" * 64
_TS = datetime(2026, 12, 27, 11, 30, 0, tzinfo=timezone.utc)


def _record(decisions: tuple[MappingDecision, ...], **overrides) -> BindingMappingRecord:
    kw = {
        "candidate_id": "cand-1",
        "candidate_version": 1,
        "transitions_sha256": _H1,
        "import_name": "imp_v1",
        "import_content_sha256": _H2,
        "contract_id": "ctr-1",
        "contract_sha256": _H3,
        "reviewer_id": "alice",
        "reviewed_at": _TS,
        "decisions": decisions,
    }
    kw.update(overrides)
    return BindingMappingRecord(**kw)


class TestBindingBridgeModels(unittest.TestCase):
    def test_round_trip_determinism_same_op_multiple_transitions_and_immutability(self) -> None:
        d2 = MappingDecision(
            transition_id="TR-2",
            decision=MappingDecisionKind.MAPPED,
            operation_id="op-shared",
            payload_draft_id="drf-1",
            path_params={"id": "{{item_id}}", "env_id": "{{env:ITEM_ENV}}"},
            query_params={"b": "2", "a": "1"},
            headers={"Authorization": "Bearer {{AUTH_TOKEN}}", "Accept": "application/json"},
            extract_vars={"created_id": "$.id"},
        )
        d1 = MappingDecision(
            transition_id="TR-1",
            decision=MappingDecisionKind.MAPPED,
            operation_id="op-shared",
            path_params={"id": "literal-42"},
        )
        d3 = MappingDecision(transition_id="TR-3", decision=MappingDecisionKind.UNMAPPED)

        r_a = _record((d2, d3, d1))
        r_b = _record((d1, d2, d3))
        sa = serialize_binding_mapping(r_a)
        sb = serialize_binding_mapping(r_b)
        self.assertEqual(sa, sb)
        self.assertEqual([d["transition_id"] for d in sa["decisions"]], ["TR-1", "TR-2", "TR-3"])
        self.assertEqual(list(sa["decisions"][1]["query_params"].keys()), ["a", "b"])

        reloaded = deserialize_binding_mapping(sa)
        self.assertEqual(serialize_binding_mapping(reloaded), sa)

        # Deep immutability
        with self.assertRaises(FrozenInstanceError):
            r_a.reviewer_id = "bob"  # type: ignore[misc]
        with self.assertRaises(TypeError):
            r_a.decisions[1].headers["X-Foo"] = "bar"  # type: ignore[index]

    def test_rejections_and_tampering(self) -> None:
        valid_mapped = MappingDecision(
            transition_id="TR-1",
            decision=MappingDecisionKind.MAPPED,
            operation_id="op-1",
        )
        rec = _record((valid_mapped,))
        ser = serialize_binding_mapping(rec)

        # Tampered content_sha256 & missing content_sha256
        with self.assertRaises(ValueError):
            deserialize_binding_mapping(dict(ser, reviewer_id="mallory"))
        no_sha = dict(ser)
        del no_sha["content_sha256"]
        with self.assertRaises(ValueError):
            deserialize_binding_mapping(no_sha)

        # Unknown top-level & decision fields
        with self.assertRaises(ValueError):
            deserialize_binding_mapping(dict(ser, extra="nope"))
        bad_dec = dict(ser["decisions"][0], extra="nope")
        with self.assertRaises(ValueError):
            deserialize_binding_mapping(dict(ser, decisions=[bad_dec]))

        # Empty decisions & duplicate transition_id
        with self.assertRaises(ValueError):
            _record(())
        with self.assertRaises(ValueError):
            _record((valid_mapped, valid_mapped))

        # Bad SHA-256 & naive datetime
        with self.assertRaises(ValueError):
            _record((valid_mapped,), transitions_sha256="not-a-sha")
        with self.assertRaises(ValueError):
            _record((valid_mapped,), reviewed_at=datetime(2026, 12, 27, 11, 30, 0))

        # MAPPED requires operation_id; UNMAPPED forbids extra data
        with self.assertRaises(ValueError):
            MappingDecision(transition_id="TR-1", decision=MappingDecisionKind.MAPPED)
        with self.assertRaises(ValueError):
            MappingDecision(
                transition_id="TR-1",
                decision=MappingDecisionKind.UNMAPPED,
                operation_id="op-1",
            )
        with self.assertRaises(ValueError):
            MappingDecision(
                transition_id="TR-1",
                decision=MappingDecisionKind.UNMAPPED,
                path_params={"id": "1"},
            )

        # path_params rules
        for bad_val in ("a/b", "{id}", "a?b", "a#b", "a b", "..", "a..b", "TODO", ""):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_val!r}"):
                MappingDecision(
                    transition_id="TR-1",
                    decision=MappingDecisionKind.MAPPED,
                    operation_id="op-1",
                    path_params={"id": bad_val},
                )

        # Sensitive headers must use {{...}} placeholder
        for bad_hdr in ("Bearer secret-token", "raw-key"):
            with self.assertRaises(ValueError):
                MappingDecision(
                    transition_id="TR-1",
                    decision=MappingDecisionKind.MAPPED,
                    operation_id="op-1",
                    headers={"Authorization": bad_hdr},
                )

    def test_rule1_trailing_newline_rejected_in_sha_and_placeholders(self) -> None:
        valid_mapped = MappingDecision(
            transition_id="TR-1",
            decision=MappingDecisionKind.MAPPED,
            operation_id="op-1",
        )
        with self.assertRaises(ValueError):
            _record((valid_mapped,), transitions_sha256=_H1 + "\n")
        with self.assertRaises(ValueError):
            MappingDecision(
                transition_id="TR-1",
                decision=MappingDecisionKind.MAPPED,
                operation_id="op-1",
                path_params={"id": "{{item_id}}\n"},
            )
        with self.assertRaises(ValueError):
            MappingDecision(
                transition_id="TR-1",
                decision=MappingDecisionKind.MAPPED,
                operation_id="op-1",
                headers={"Authorization": "Bearer {{AUTH_TOKEN}}\n"},
            )

    def test_rule2_strict_placeholder_syntax_for_all_fields_and_sensitive_headers(self) -> None:
        for bad_hdr in ("Bearer {{1bad}}", "Bearer {{a-b}}", "{{a.b}}", "{{env:bad-name}}", "{{}}"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_hdr!r}"):
                MappingDecision(
                    transition_id="TR-1",
                    decision=MappingDecisionKind.MAPPED,
                    operation_id="op-1",
                    headers={"Authorization": bad_hdr},
                )
        # Valid {{name}} and {{env:NAME}} pass
        ok = MappingDecision(
            transition_id="TR-1",
            decision=MappingDecisionKind.MAPPED,
            operation_id="op-1",
            headers={"Authorization": "Bearer {{env:API_TOKEN}}"},
        )
        self.assertEqual(ok.headers["Authorization"], "Bearer {{env:API_TOKEN}}")

    def test_rule3_sensitive_query_params_must_use_placeholder(self) -> None:
        for key in ("token", "apikey", "api-key", "x-api-key", "password", "Authorization"):
            secret_val = "s3cr3t-literal-value"
            with self.assertRaises(ValueError) as ctx:
                MappingDecision(
                    transition_id="TR-1",
                    decision=MappingDecisionKind.MAPPED,
                    operation_id="op-1",
                    query_params={key: secret_val},
                )
            self.assertNotIn(secret_val, str(ctx.exception))
        ok = MappingDecision(
            transition_id="TR-1",
            decision=MappingDecisionKind.MAPPED,
            operation_id="op-1",
            query_params={"token": "{{env:API_TOKEN}}"},
        )
        self.assertEqual(ok.query_params["token"], "{{env:API_TOKEN}}")

    def test_rule4_control_chars_rejected_in_headers_query_and_extract_vars(self) -> None:
        for field_name, kw in (
            ("headers", {"headers": {"X-Bad\r": "val"}}),
            ("headers", {"headers": {"X-Test": "a\nb"}}),
            ("query_params", {"query_params": {"q\x00": "val"}}),
            ("query_params", {"query_params": {"q": "a\rb"}}),
            ("extract_vars", {"extract_vars": {"v\n": "$.id"}}),
            ("extract_vars", {"extract_vars": {"v": "$.id\x07"}}),
        ):
            with self.assertRaises(ValueError, msg=f"Should reject control char in {field_name}"):
                MappingDecision(
                    transition_id="TR-1",
                    decision=MappingDecisionKind.MAPPED,
                    operation_id="op-1",
                    **kw,
                )

    def test_rule5_stray_braces_rejected_in_header_and_query_values(self) -> None:
        for kw in (
            {"headers": {"X-Custom": "{bad}"}},
            {"headers": {"X-Custom": "prefix {{1bad}}"}},
            {"headers": {"X-Custom": "a}b"}},
            {"query_params": {"q": "{bad}"}},
            {"query_params": {"q": "pre-{{foo}-post"}},
            {"query_params": {"q": "{{a.b}}"}},
        ):
            with self.assertRaises(ValueError, msg=f"Should reject stray brace in {kw}"):
                MappingDecision(
                    transition_id="TR-1",
                    decision=MappingDecisionKind.MAPPED,
                    operation_id="op-1",
                    **kw,
                )

    def test_rule6_path_params_literal_allowlist_and_no_percent_encoding(self) -> None:
        for bad_val in (".", "..", "a..b", "TODO", "a%20b", "a%2Fb", "a:b", "a@b", "a=b"):
            with self.assertRaises(ValueError) as ctx:
                MappingDecision(
                    transition_id="TR-1",
                    decision=MappingDecisionKind.MAPPED,
                    operation_id="op-1",
                    path_params={"id": bad_val},
                )
            if len(bad_val) > 1:
                self.assertNotIn(bad_val, str(ctx.exception))
        ok = MappingDecision(
            transition_id="TR-1",
            decision=MappingDecisionKind.MAPPED,
            operation_id="op-1",
            path_params={"id": "item_1-2.3~ok"},
        )
        self.assertEqual(ok.path_params["id"], "item_1-2.3~ok")

    def test_rule7_mapping_keys_with_surrounding_whitespace_rejected(self) -> None:
        for kw in (
            {"path_params": {" id": "1"}},
            {"path_params": {"id ": "1"}},
            {"query_params": {" q": "1"}},
            {"headers": {"X-Foo ": "bar"}},
            {"extract_vars": {" v": "$.id"}},
        ):
            with self.assertRaises(ValueError, msg=f"Should reject padded key in {kw}"):
                MappingDecision(
                    transition_id="TR-1",
                    decision=MappingDecisionKind.MAPPED,
                    operation_id="op-1",
                    **kw,
                )


if __name__ == "__main__":
    unittest.main()
