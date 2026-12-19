"""Integration tests for M19.4 CoverageService sidecar loading & failure isolation."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from featureguard.cli.main import main as cli_main
from featureguard.coverage import (
    ASSERTION_META_SCHEMA_VERSION,
    AssertionStrength,
    PersistedAssertionMeta,
    SequenceExecutionSummary,
    build_assertion_meta_sidecar,
    serialize_assertion_meta,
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
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    CoverageService,
    serialize_run_record,
    serialize_spec,
)
from featureguard.services.models import RunRecord


def _seed(proj: Path) -> tuple[str, ExpectedBehaviourSpec, VerificationReport, OracleMapping]:
    handle = create_project(proj, "M194Demo")
    pid = handle.metadata.project_id
    sp = SourceSpan(0, 6, 1, 1, "action")
    req = AtomicRequirement(
        "REQ-001", "Create student", None, (),
        ProvenancedClaim("create", ProvenanceKind.EXPLICIT, sp),
        (
            ProvenancedClaim("201 created", ProvenanceKind.EXPLICIT, sp),
            ProvenancedClaim("exact name", ProvenanceKind.EXPLICIT, sp),
        ),
        (), (), sp, RequirementStatus.CLEAR, (),
    )
    spec = ExpectedBehaviourSpec("SPEC-1", "a" * 64, "a" * 64, (req,))
    a1 = OracleAssertion("A-1", "expected_outcomes[0]", "SEQ-1", "s1", AssertionKind.HTTP_STATUS, requirement_id="REQ-001", expected=201)
    a2 = OracleAssertion("A-2", "expected_outcomes[1]", "SEQ-1", "s1", AssertionKind.JSON_FIELD_EQUALS, requirement_id="REQ-001", json_path="$.name", expected="Alice")
    mapping = OracleMapping("SPEC-1", (RequirementBinding("REQ-001", (SequenceStepScope("SEQ-1", ("s1",)),), target_assertions=(a1, a2)),))
    vr = VerificationReport(
        report_id="rep-1", spec_id="SPEC-1", original_text_sha256="a" * 64,
        normalized_text_sha256="a" * 64, run_id="run-1",
        requirement_results=(
            RequirementVerificationResult(
                "REQ-001", "Create student", RequirementStatus.CLEAR, OracleVerdictKind.PASS,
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
    save_artifact(proj, ArtifactCategory.REQUIREMENTS, "spec", serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION)
    return pid, spec, vr, mapping


class TestCoverageSidecarIntegration(unittest.TestCase):
    def test_loaded_sidecar_populates_strength_counts_in_service_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            shared = Path(tmp) / "shared"
            pid, spec, vr, mapping = _seed(proj)
            sidecar = build_assertion_meta_sidecar(
                run_id="run_01", workflow_id="wf-1", spec_id=spec.spec_id,
                spec_hashes=(spec.original_text_sha256, spec.normalized_text_sha256),
                oracle_mapping=mapping, verification_report=vr,
                sequence_summaries=(SequenceExecutionSummary("SEQ-1", ("s1",), ("s1",), False, True),),
            )
            sha = sidecar.content_sha256()
            stem = f"run_01.{sha[:12]}.assertion_meta"
            save_artifact(proj, ArtifactCategory.RUNS, stem, serialize_assertion_meta(sidecar), schema_version=ASSERTION_META_SCHEMA_VERSION)
            rec = RunRecord(
                "wf-1", pid, WorkflowStatus.COMPLETED, spec.spec_id,
                (spec.original_text_sha256, spec.normalized_text_sha256),
                verification_report=vr, assertion_meta_ref=f"{stem}.json", assertion_meta_sha256=sha,
            )
            save_artifact(proj, ArtifactCategory.RUNS, "run_01", serialize_run_record(rec), schema_version=DOMAIN_SERIALIZATION_VERSION)

            old = os.environ.get("FEATUREGUARD_KNOWLEDGE_DIR")
            os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = str(shared)
            try:
                out, err = io.StringIO(), io.StringIO()
                code = cli_main(["--json", "--project-path", str(proj), "coverage", "analyze", "--spec", "spec", "--run", "run_01"], stdout=out, stderr=err)
            finally:
                if old is None:
                    os.environ.pop("FEATUREGUARD_KNOWLEDGE_DIR", None)
                else:
                    os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = old
            self.assertEqual(code, 0, err.getvalue())
            data = json.loads(out.getvalue())
            self.assertEqual(data["assertion_meta_status"], "loaded")
            req_out = data["matrix"]["requirements"][0]
            self.assertEqual(req_out["m4_verdict"], "pass")
            self.assertEqual(req_out["assertion_strength_summary"], {"weak": 1, "moderate": 0, "strong": 1})

    def test_missing_corrupt_mismatch_and_tampered_sidecars_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            pid, spec, vr, mapping = _seed(proj)
            svc = CoverageService()

            # Legacy run (no sidecar ref) -> unavailable_not_persisted
            legacy = RunRecord("wf-leg", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr)
            save_artifact(proj, ArtifactCategory.RUNS, "run_leg", serialize_run_record(legacy), schema_version=DOMAIN_SERIALIZATION_VERSION)
            r_leg = svc.analyze(proj, spec_name="spec", run_name="run_leg")
            self.assertEqual(r_leg.assertion_meta_status, "unavailable_not_persisted")
            self.assertEqual(r_leg.matrix.requirements[0].m4_verdict, "pass")

            # Missing sidecar -> rejected
            miss = RunRecord("wf-m", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr, assertion_meta_ref="run_m.deadbeef.assertion_meta.json", assertion_meta_sha256="c" * 64)
            save_artifact(proj, ArtifactCategory.RUNS, "run_m", serialize_run_record(miss), schema_version=DOMAIN_SERIALIZATION_VERSION)
            r_miss = svc.analyze(proj, spec_name="spec", run_name="run_m")
            self.assertEqual(r_miss.assertion_meta_status, "rejected")
            self.assertEqual(r_miss.matrix.requirements[0].m4_verdict, "pass")

            # Corrupt JSON -> rejected
            (proj / "runs" / "run_bad.assertion_meta.json").write_text("{corrupt", encoding="utf-8")
            bad = RunRecord("wf-b", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr, assertion_meta_ref="run_bad.assertion_meta.json", assertion_meta_sha256="c" * 64)
            save_artifact(proj, ArtifactCategory.RUNS, "run_bad", serialize_run_record(bad), schema_version=DOMAIN_SERIALIZATION_VERSION)
            self.assertEqual(svc.analyze(proj, spec_name="spec", run_name="run_bad").assertion_meta_status, "rejected")

            # Digest mismatch & tampered strength -> rejected
            sidecar = build_assertion_meta_sidecar(
                run_id="run_d", workflow_id="wf-d", spec_id=spec.spec_id,
                spec_hashes=(spec.original_text_sha256, spec.normalized_text_sha256),
                oracle_mapping=mapping, verification_report=vr,
            )
            save_artifact(proj, ArtifactCategory.RUNS, "run_d.assertion_meta", serialize_assertion_meta(sidecar), schema_version=ASSERTION_META_SCHEMA_VERSION)
            dm = RunRecord("wf-d", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr, assertion_meta_ref="run_d.assertion_meta.json", assertion_meta_sha256="f" * 64)
            save_artifact(proj, ArtifactCategory.RUNS, "run_d", serialize_run_record(dm), schema_version=DOMAIN_SERIALIZATION_VERSION)
            self.assertEqual(svc.analyze(proj, spec_name="spec", run_name="run_d").assertion_meta_status, "rejected")

            weak_m = sidecar.assertions[0]
            tampered_sc = type(sidecar)(
                sidecar.schema_version, "run_t", "wf-t", sidecar.spec_id, sidecar.spec_hashes,
                (PersistedAssertionMeta(**{**weak_m.__dict__, "strength": AssertionStrength.STRONG}),), (),
            )
            save_artifact(proj, ArtifactCategory.RUNS, "run_t.assertion_meta", serialize_assertion_meta(tampered_sc), schema_version=ASSERTION_META_SCHEMA_VERSION)
            tm = RunRecord("wf-t", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr, assertion_meta_ref="run_t.assertion_meta.json", assertion_meta_sha256=tampered_sc.content_sha256())
            save_artifact(proj, ArtifactCategory.RUNS, "run_t", serialize_run_record(tm), schema_version=DOMAIN_SERIALIZATION_VERSION)
            self.assertEqual(svc.analyze(proj, spec_name="spec", run_name="run_t").assertion_meta_status, "rejected")


if __name__ == "__main__":
    unittest.main()
