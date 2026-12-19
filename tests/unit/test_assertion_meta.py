"""Unit tests for M19.2 AssertionMetadataSidecar models & strict serialization."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import json
import unittest

from featureguard.coverage import (
    ASSERTION_META_SCHEMA_VERSION,
    AssertionMetadataSidecar,
    AssertionMetaLimits,
    AssertionStrength,
    ExpectedValueSummary,
    PersistedAssertionMeta,
    SequenceExecutionSummary,
    compute_expected_sha256,
    deserialize_assertion_meta,
    loads_assertion_meta_json,
    serialize_assertion_meta,
)
from featureguard.oracle.models import AssertionKind, OracleVerdictKind


def _sample_sidecar() -> AssertionMetadataSidecar:
    a = PersistedAssertionMeta(
        assertion_id="AST-1",
        requirement_id="REQ-001",
        invariant_id=None,
        claim_ref="expected_outcomes[0]",
        sequence_id="SEQ-1",
        step_id="step_1",
        kind=AssertionKind.JSON_FIELD_EQUALS,
        json_path="$.status",
        expected_summary=ExpectedValueSummary(
            value_type="string",
            expected_sha256=compute_expected_sha256("ok"),
        ),
        verdict=OracleVerdictKind.PASS,
        strength=AssertionStrength.STRONG,
    )
    seq = SequenceExecutionSummary(
        sequence_id="SEQ-1",
        step_ids=("step_1",),
        observed_step_ids=("step_1",),
        aborted=False,
        complete=True,
    )
    return AssertionMetadataSidecar(
        schema_version=ASSERTION_META_SCHEMA_VERSION,
        run_id="run_01",
        workflow_id="wf-1",
        spec_id="SPEC-1",
        spec_hashes=("a" * 64, "b" * 64),
        assertions=(a,),
        sequence_summaries=(seq,),
    )


class TestAssertionMetaSidecar(unittest.TestCase):
    def test_round_trip_determinism_and_immutability(self) -> None:
        s = _sample_sidecar()
        d1 = serialize_assertion_meta(s)
        d2 = serialize_assertion_meta(s)
        self.assertEqual(d1, d2)
        loaded = deserialize_assertion_meta(d1)
        self.assertEqual(loaded, s)
        self.assertEqual(loaded.content_sha256(), s.content_sha256())
        with self.assertRaises(FrozenInstanceError):
            s.run_id = "mutated"  # type: ignore[misc]

    def test_strict_schema_duplicate_keys_digest_and_forbidden_fields(self) -> None:
        s = _sample_sidecar()
        raw = serialize_assertion_meta(s)

        # Unsupported / newer schema version
        bad_ver = {**raw, "schema_version": "2.0"}
        with self.assertRaises(ValueError):
            deserialize_assertion_meta(bad_ver)

        # Missing or tampered content_sha256
        no_sha = {k: v for k, v in raw.items() if k != "content_sha256"}
        with self.assertRaises(ValueError):
            deserialize_assertion_meta(no_sha)
        tampered = {**raw, "run_id": "run_02"}
        with self.assertRaises(ValueError):
            deserialize_assertion_meta(tampered)

        # Forbidden raw body / secret / unsupported field
        for bad_key in ("response_body", "authorization", "execution_trace", "unknown_extra"):
            bad = {**raw, bad_key: "x"}
            with self.assertRaises(ValueError):
                deserialize_assertion_meta(bad)

        # Duplicate JSON keys rejected
        dup_json = '{"schema_version":"1.0","schema_version":"1.0"}'
        with self.assertRaises(ValueError):
            loads_assertion_meta_json(dup_json)

        # Invalid enum values rejected
        bad_enum = dict(raw)
        bad_enum["assertions"] = [{**raw["assertions"][0], "kind": "invented_kind"}]
        with self.assertRaises(ValueError):
            deserialize_assertion_meta(bad_enum)

        # Oversized payload & collection limits enforced
        tiny = AssertionMetaLimits(max_json_bytes=64)
        with self.assertRaises(ValueError):
            serialize_assertion_meta(s, limits=tiny)
        with self.assertRaises(ValueError):
            loads_assertion_meta_json(json.dumps(raw), limits=tiny)
        with self.assertRaises(ValueError):
            AssertionMetaLimits(max_assertions=0)


if __name__ == "__main__":
    unittest.main()
