"""Unit & integration tests for M19.3 AssertionMetadataSidecar persistence."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from featureguard.coverage import (
    ASSERTION_META_SCHEMA_VERSION,
    AssertionStrength,
    PersistedAssertionMeta,
    SequenceExecutionSummary,
    build_assertion_meta_sidecar,
    deserialize_assertion_meta,
    serialize_assertion_meta,
    validate_assertion_meta_ref,
    verify_persisted_assertion_strengths,
)
from featureguard.oracle.models import (
    AssertionKind,
    AssertionResult,
    EvidenceCitation,
    ImplementationStatus,
    OracleAssertion,
    OracleMapping,
    OracleVerdictKind,
    RequirementBinding,
    RequirementVerificationResult,
    SequenceStepScope,
    VerificationReport,
)
from featureguard.orchestrator import WorkflowStatus
from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import RequirementStatus
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    VerificationService,
    deserialize_run_record,
    serialize_run_record,
)
from featureguard.services.models import RunRecord


class TestAssertionMetaPersistence(unittest.TestCase):
    def test_build_and_strength_consistency_verification(self) -> None:
        a1 = OracleAssertion("A-1", "expected_outcomes[0]", "SEQ-1", "s1", AssertionKind.HTTP_STATUS, requirement_id="REQ-001", expected=201)
        a2 = OracleAssertion("A-2", "expected_outcomes[1]", "SEQ-1", "s1", AssertionKind.JSON_FIELD_EQUALS, requirement_id="REQ-001", json_path="$.name", expected="Alice")
        mapping = OracleMapping("SPEC-1", (RequirementBinding("REQ-001", (SequenceStepScope("SEQ-1", ("s1",)),), target_assertions=(a1, a2)),))
        vr = VerificationReport(
            report_id="rep-1", spec_id="SPEC-1", original_text_sha256="a" * 64,
            normalized_text_sha256="a" * 64, run_id="run-1",
            requirement_results=(
                RequirementVerificationResult(
                    "REQ-001", "Create", RequirementStatus.CLEAR, OracleVerdictKind.PASS,
                    ImplementationStatus.IMPLEMENTED, 2, 0,
                    target_assertion_results=(
                        AssertionResult("A-1", "expected_outcomes[0]", OracleVerdictKind.PASS, "201", EvidenceCitation("SEQ-1", "s1", 201)),
                        AssertionResult("A-2", "expected_outcomes[1]", OracleVerdictKind.PASS, "eq", EvidenceCitation("SEQ-1", "s1", 201)),
                    ),
                ),
            ),
            global_invariant_results=(), overall_verdict=OracleVerdictKind.PASS,
            counts_by_verdict={"pass": 1}, trace_sequence_ids=("SEQ-1",),
        )
        seq_sum = SequenceExecutionSummary("SEQ-1", ("s1",), ("s1",), False, True)
        sidecar = build_assertion_meta_sidecar(
            run_id="run_01", workflow_id="wf-1", spec_id="SPEC-1",
            spec_hashes=("a" * 64, "a" * 64), oracle_mapping=mapping,
            verification_report=vr, sequence_summaries=(seq_sum,),
        )
        verify_persisted_assertion_strengths(sidecar)
        self.assertEqual({a.assertion_id: a.strength for a in sidecar.assertions}, {"A-1": AssertionStrength.WEAK, "A-2": AssertionStrength.STRONG})
        # Round-trip intact
        self.assertEqual(deserialize_assertion_meta(serialize_assertion_meta(sidecar)), sidecar)

        # Tampered strength (WEAK -> STRONG) rejected by verify_persisted_assertion_strengths
        weak_meta = sidecar.assertions[0]
        inflated = PersistedAssertionMeta(**{**weak_meta.__dict__, "strength": AssertionStrength.STRONG})
        with self.assertRaises(ValueError):
            verify_persisted_assertion_strengths(
                type(sidecar)(
                    sidecar.schema_version, sidecar.run_id, sidecar.workflow_id,
                    sidecar.spec_id, sidecar.spec_hashes, (inflated,), sidecar.sequence_summaries,
                )
            )

    def test_run_record_optional_ref_validation_and_legacy_compat(self) -> None:
        # Legacy RunRecord without assertion_meta_ref / sha256 still deserializes cleanly
        legacy = RunRecord("wf-old", "proj-1", WorkflowStatus.COMPLETED)
        raw_legacy = serialize_run_record(legacy)
        self.assertNotIn("assertion_meta_ref", raw_legacy)
        loaded_legacy = deserialize_run_record(raw_legacy)
        self.assertIsNone(loaded_legacy.assertion_meta_ref)
        self.assertIsNone(loaded_legacy.assertion_meta_sha256)

        # New RunRecord with valid ref & sha256 round-trips
        modern = RunRecord(
            "wf-new", "proj-1", WorkflowStatus.COMPLETED,
            assertion_meta_ref="run_01.assertion_meta.json",
            assertion_meta_sha256="c" * 64,
        )
        loaded_modern = deserialize_run_record(serialize_run_record(modern))
        self.assertEqual(loaded_modern.assertion_meta_ref, "run_01.assertion_meta.json")
        self.assertEqual(loaded_modern.assertion_meta_sha256, "c" * 64)

        # Invalid refs rejected
        for bad in ("../evil.assertion_meta.json", "/abs/run.assertion_meta.json", "run.json", "a/b.assertion_meta.json"):
            with self.assertRaises(ValueError):
                validate_assertion_meta_ref(bad)

    def test_list_runs_excludes_assertion_meta_sidecars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            handle = create_project(proj, "ListRunsDemo")
            rec = RunRecord("wf-1", handle.metadata.project_id, WorkflowStatus.COMPLETED)
            save_artifact(proj, ArtifactCategory.RUNS, "run_01", serialize_run_record(rec), schema_version=DOMAIN_SERIALIZATION_VERSION)
            save_artifact(proj, ArtifactCategory.RUNS, "run_01.assertion_meta", {"placeholder": True}, schema_version=ASSERTION_META_SCHEMA_VERSION)
            listed = VerificationService().list_runs(proj)
            names = [info.name for info in listed]
            self.assertEqual(names, ["run_01"])


if __name__ == "__main__":
    unittest.main()
