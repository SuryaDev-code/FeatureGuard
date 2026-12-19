"""M19.5 Fresh-process CLI E2E & adversarial sidecar traceability audit tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from featureguard.coverage import (
    ASSERTION_META_SCHEMA_VERSION,
    AssertionStrength,
    PersistedAssertionMeta,
    SequenceExecutionSummary,
    build_assertion_meta_sidecar,
    serialize_assertion_meta,
    validate_assertion_meta_ref,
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
from featureguard.project import ArtifactCategory, ProjectError, create_project, save_artifact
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
    VerificationService,
    serialize_run_record,
    serialize_spec,
)
from featureguard.services.models import RunRecord


def _seed(proj: Path) -> tuple[str, ExpectedBehaviourSpec, VerificationReport, OracleMapping]:
    handle = create_project(proj, "M195E2E")
    pid = handle.metadata.project_id
    sp = SourceSpan(0, 6, 1, 1, "action")
    req = AtomicRequirement(
        "REQ-001", "Create student", None, (),
        ProvenancedClaim("create", ProvenanceKind.EXPLICIT, sp),
        (
            ProvenancedClaim("returns 201", ProvenanceKind.EXPLICIT, sp),
            ProvenancedClaim("returns header", ProvenanceKind.EXPLICIT, sp),
            ProvenancedClaim("returns exact name", ProvenanceKind.EXPLICIT, sp),
        ),
        (), (), sp, RequirementStatus.CLEAR, (),
    )
    spec = ExpectedBehaviourSpec("SPEC-M19", "a" * 64, "b" * 64, (req,))
    a1 = OracleAssertion("A-1", "expected_outcomes[0]", "SEQ-1", "s1", AssertionKind.HTTP_STATUS, requirement_id="REQ-001", expected=201)
    a2 = OracleAssertion("A-2", "expected_outcomes[1]", "SEQ-1", "s1", AssertionKind.RESPONSE_HEADER_EQUALS, requirement_id="REQ-001", header_name="content-type", expected="application/json")
    a3 = OracleAssertion("A-3", "expected_outcomes[2]", "SEQ-1", "s1", AssertionKind.JSON_FIELD_EQUALS, requirement_id="REQ-001", json_path="$.name", expected="SuperSecretName")
    mapping = OracleMapping(
        "SPEC-M19",
        (RequirementBinding("REQ-001", (SequenceStepScope("SEQ-1", ("s1",)),), target_assertions=(a1, a2, a3)),),
    )
    vr = VerificationReport(
        report_id="rep-m19", spec_id="SPEC-M19", original_text_sha256="a" * 64,
        normalized_text_sha256="b" * 64, run_id="run-m19",
        requirement_results=(
            RequirementVerificationResult(
                "REQ-001", "Create student", RequirementStatus.CLEAR, OracleVerdictKind.PASS,
                ImplementationStatus.IMPLEMENTED, 3, 0,
                target_assertion_results=(
                    AssertionResult("A-1", "expected_outcomes[0]", OracleVerdictKind.PASS, "201", EvidenceCitation("SEQ-1", "s1", 201)),
                    AssertionResult("A-2", "expected_outcomes[1]", OracleVerdictKind.PASS, "hdr", EvidenceCitation("SEQ-1", "s1", 201)),
                    AssertionResult("A-3", "expected_outcomes[2]", OracleVerdictKind.PASS, "eq", EvidenceCitation("SEQ-1", "s1", 201)),
                ),
            ),
        ),
        global_invariant_results=(), overall_verdict=OracleVerdictKind.PASS,
        counts_by_verdict={"pass": 1}, trace_sequence_ids=("SEQ-1",),
    )
    save_artifact(proj, ArtifactCategory.REQUIREMENTS, "spec", serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION)
    return pid, spec, vr, mapping


class TestM19TraceabilityE2E(unittest.TestCase):
    def test_fresh_process_cli_loads_persisted_sidecar_and_excludes_secrets(self) -> None:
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
            sidecar_path = save_artifact(
                proj, ArtifactCategory.RUNS, stem,
                serialize_assertion_meta(sidecar),
                schema_version=ASSERTION_META_SCHEMA_VERSION,
                overwrite=False,
            )
            # Confirm overwrite=False refuses colliding sidecar
            with self.assertRaises(ProjectError):
                save_artifact(
                    proj, ArtifactCategory.RUNS, stem,
                    serialize_assertion_meta(sidecar),
                    schema_version=ASSERTION_META_SCHEMA_VERSION,
                    overwrite=False,
                )
            # Confirm zero raw expected literals or response bodies on disk
            raw_text = sidecar_path.read_text(encoding="utf-8")
            self.assertNotIn("SuperSecretName", raw_text)
            self.assertNotIn("response_body", raw_text)

            rec = RunRecord(
                "wf-1", pid, WorkflowStatus.COMPLETED, spec.spec_id,
                (spec.original_text_sha256, spec.normalized_text_sha256),
                verification_report=vr, assertion_meta_ref=f"{stem}.json",
                assertion_meta_sha256=sha,
            )
            save_artifact(proj, ArtifactCategory.RUNS, "run_01", serialize_run_record(rec), schema_version=DOMAIN_SERIALIZATION_VERSION)

            # runs list excludes digest-addressed sidecar
            self.assertEqual([i.name for i in VerificationService().list_runs(proj)], ["run_01"])

            # Fresh OS subprocess CLI invocation
            env = dict(os.environ)
            env["FEATUREGUARD_KNOWLEDGE_DIR"] = str(shared)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import sys; from featureguard.cli.main import main; raise SystemExit(main(sys.argv[1:]))",
                    "--json", "--project-path", str(proj), "coverage", "analyze", "--spec", "spec", "--run", "run_01",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["assertion_meta_status"], "loaded")
            req_out = data["matrix"]["requirements"][0]
            self.assertEqual(req_out["m4_verdict"], "pass")
            self.assertEqual(req_out["assertion_strength_summary"], {"weak": 1, "moderate": 1, "strong": 1})

    def test_adversarial_sidecar_cases_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            pid, spec, vr, mapping = _seed(proj)
            svc = CoverageService()
            base_sc = build_assertion_meta_sidecar(
                run_id="r1", workflow_id="wf-1", spec_id=spec.spec_id,
                spec_hashes=(spec.original_text_sha256, spec.normalized_text_sha256),
                oracle_mapping=mapping, verification_report=vr,
            )

            # 1. Invalid reference path rejected
            for bad_ref in ("../escape.assertion_meta.json", "sub/a.assertion_meta.json", "run.json"):
                with self.assertRaises(ValueError):
                    validate_assertion_meta_ref(bad_ref)

            # 2. Byte modification on disk
            stem_mod = "run_mod.assertion_meta"
            p_mod = save_artifact(proj, ArtifactCategory.RUNS, stem_mod, serialize_assertion_meta(base_sc), schema_version=ASSERTION_META_SCHEMA_VERSION)
            rec_mod = RunRecord("wf-1", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr, assertion_meta_ref=f"{stem_mod}.json", assertion_meta_sha256=base_sc.content_sha256())
            save_artifact(proj, ArtifactCategory.RUNS, "run_mod", serialize_run_record(rec_mod), schema_version=DOMAIN_SERIALIZATION_VERSION)
            p_mod.write_text(p_mod.read_text(encoding="utf-8").replace("wf-1", "wf-X"), encoding="utf-8")
            res_mod = svc.analyze(proj, spec_name="spec", run_name="run_mod")
            self.assertEqual(res_mod.assertion_meta_status, "rejected")
            self.assertEqual(res_mod.matrix.requirements[0].m4_verdict, "pass")

            # 3. Duplicate JSON keys
            (proj / "runs" / "run_dup.assertion_meta.json").write_text('{"schema_version":"1.0","schema_version":"1.0","payload":{}}', encoding="utf-8")
            rec_dup = RunRecord("wf-1", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr, assertion_meta_ref="run_dup.assertion_meta.json", assertion_meta_sha256=base_sc.content_sha256())
            save_artifact(proj, ArtifactCategory.RUNS, "run_dup", serialize_run_record(rec_dup), schema_version=DOMAIN_SERIALIZATION_VERSION)
            self.assertEqual(svc.analyze(proj, spec_name="spec", run_name="run_dup").assertion_meta_status, "rejected")

            # 4. Unsupported schema version
            save_artifact(proj, ArtifactCategory.RUNS, "run_ver.assertion_meta", serialize_assertion_meta(base_sc), schema_version="2.0")
            rec_ver = RunRecord("wf-1", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr, assertion_meta_ref="run_ver.assertion_meta.json", assertion_meta_sha256=base_sc.content_sha256())
            save_artifact(proj, ArtifactCategory.RUNS, "run_ver", serialize_run_record(rec_ver), schema_version=DOMAIN_SERIALIZATION_VERSION)
            self.assertEqual(svc.analyze(proj, spec_name="spec", run_name="run_ver").assertion_meta_status, "rejected")

            # 5. Truncated JSON
            (proj / "runs" / "run_trunc.assertion_meta.json").write_text('{"schema_version":"1.0"', encoding="utf-8")
            rec_trunc = RunRecord("wf-1", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr, assertion_meta_ref="run_trunc.assertion_meta.json", assertion_meta_sha256=base_sc.content_sha256())
            save_artifact(proj, ArtifactCategory.RUNS, "run_trunc", serialize_run_record(rec_trunc), schema_version=DOMAIN_SERIALIZATION_VERSION)
            self.assertEqual(svc.analyze(proj, spec_name="spec", run_name="run_trunc").assertion_meta_status, "rejected")

            # 6. Spec fingerprint mismatch
            bad_spec_sc = type(base_sc)(base_sc.schema_version, "r1", "wf-1", "OTHER-SPEC", ("c" * 64, "d" * 64), base_sc.assertions, ())
            save_artifact(proj, ArtifactCategory.RUNS, "run_sp.assertion_meta", serialize_assertion_meta(bad_spec_sc), schema_version=ASSERTION_META_SCHEMA_VERSION)
            rec_sp = RunRecord("wf-1", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr, assertion_meta_ref="run_sp.assertion_meta.json", assertion_meta_sha256=bad_spec_sc.content_sha256())
            save_artifact(proj, ArtifactCategory.RUNS, "run_sp", serialize_run_record(rec_sp), schema_version=DOMAIN_SERIALIZATION_VERSION)
            self.assertEqual(svc.analyze(proj, spec_name="spec", run_name="run_sp").assertion_meta_status, "rejected")

            # 7. Strength tampering
            weak_m = base_sc.assertions[0]
            tamp_sc = type(base_sc)(
                base_sc.schema_version, "r1", "wf-1", spec.spec_id, base_sc.spec_hashes,
                (PersistedAssertionMeta(**{**weak_m.__dict__, "strength": AssertionStrength.STRONG}),), (),
            )
            save_artifact(proj, ArtifactCategory.RUNS, "run_t.assertion_meta", serialize_assertion_meta(tamp_sc), schema_version=ASSERTION_META_SCHEMA_VERSION)
            rec_t = RunRecord("wf-1", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr, assertion_meta_ref="run_t.assertion_meta.json", assertion_meta_sha256=tamp_sc.content_sha256())
            save_artifact(proj, ArtifactCategory.RUNS, "run_t", serialize_run_record(rec_t), schema_version=DOMAIN_SERIALIZATION_VERSION)
            self.assertEqual(svc.analyze(proj, spec_name="spec", run_name="run_t").assertion_meta_status, "rejected")

            # 8. Legacy RunRecord (no sidecar ref) -> unavailable_not_persisted
            rec_leg = RunRecord("wf-leg", pid, WorkflowStatus.COMPLETED, spec.spec_id, (spec.original_text_sha256, spec.normalized_text_sha256), verification_report=vr)
            save_artifact(proj, ArtifactCategory.RUNS, "run_leg", serialize_run_record(rec_leg), schema_version=DOMAIN_SERIALIZATION_VERSION)
            res_leg = svc.analyze(proj, spec_name="spec", run_name="run_leg")
            self.assertEqual(res_leg.assertion_meta_status, "unavailable_not_persisted")
            self.assertEqual(res_leg.matrix.requirements[0].m4_verdict, "pass")


if __name__ == "__main__":
    unittest.main()
