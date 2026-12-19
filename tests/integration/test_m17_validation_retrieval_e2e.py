"""End-to-end Experiments A-G for M17.8 validation-aware retrieval & M4 invariance."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from featureguard.cli.main import main as cli_main
from featureguard.knowledge import (
    KNOWLEDGE_SCHEMA_VERSION,
    VALIDATION_SCHEMA_VERSION,
    ApplicabilityContext,
    ConfidenceBreakdown,
    ContradictionKind,
    ContradictionRecord,
    CurrentEnvironmentContext,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    ReliabilityState,
    RetrievalQuery,
    SharedKnowledgeStore,
    ValidationAssessment,
    ValidationEvidenceSourceKind,
    ValidationObservation,
    ValidationOutcome,
    ValidationOverlayStore,
    compute_independence_key,
    compute_project_origin_hash,
    retrieve_knowledge,
    retrieve_with_validation,
)
from featureguard.oracle.models import (
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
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
    DiagnosticsService,
    serialize_run_record,
    serialize_spec,
)
from featureguard.services.models import RunRecord

REPO_ROOT = Path(__file__).resolve().parents[2]


def _item(kid: str, *, scope: MemoryScope = MemoryScope.PROJECT_LOCAL, project_id: str | None = "proj-a") -> KnowledgeItem:
    prov = KnowledgeProvenance(
        project_id=project_id,
        framework_tags=("fastapi",),
        sources=(KnowledgeSource("exp", "e1", "a" * 64, "2026-12-19T10:00:00+00:00"),),
        origin_sha256="b" * 64,
    )
    status = (
        KnowledgeValidationStatus.HUMAN_APPROVED
        if scope is MemoryScope.SHARED_GLOBAL
        else KnowledgeValidationStatus.VALIDATED_DETERMINISTIC
    )
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": kid,
        "scope": scope.value,
        "category": KnowledgeCategory.DEFECT_PATTERN.value,
        "title": "DELETE missing state mutation",
        "summary": "Verify DELETE 204 followed by GET 404.",
        "pattern_tags": ["delete", "state_mutation"],
        "framework_tags": ["fastapi"],
        "recommended_checks": ["GET 404 after DELETE 204."],
        "limitations": ["Advisory only."],
        "confidence": KnowledgeConfidence.LOW.value,
        "validation_status": status.value,
        "provenance": prov.to_dict(),
        "revision": 1,
        "supersedes_id": None,
        "relationships": [],
        "advisory_only": True,
    }
    return KnowledgeItem(
        knowledge_id=kid,
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        scope=scope,
        category=KnowledgeCategory.DEFECT_PATTERN,
        title="DELETE missing state mutation",
        summary="Verify DELETE 204 followed by GET 404.",
        pattern_tags=("delete", "state_mutation"),
        framework_tags=("fastapi",),
        recommended_checks=("GET 404 after DELETE 204.",),
        limitations=("Advisory only.",),
        confidence=KnowledgeConfidence.LOW,
        validation_status=status,
        provenance=prov,
        revision=1,
        supersedes_id=None,
        relationships=(),
        content_sha256=KnowledgeItem.compute_sha256(payload),
        advisory_only=True,
    )


def _assess(kid: str, state: ReliabilityState, conf: KnowledgeConfidence) -> ValidationAssessment:
    cb = ConfidenceBreakdown(
        calibrated_confidence=conf,
        independent_supporting_runs=2,
        distinct_project_origins=2,
        independent_contradicting_runs=0,
        evidence_tier_score=2,
        has_human_validation=True,
        is_stale=(state is ReliabilityState.STALE),
        is_disputed=(state is ReliabilityState.DISPUTED),
        reasons=("test",),
    )
    return ValidationAssessment(
        assessment_id=f"va-{kid}",
        schema_version=VALIDATION_SCHEMA_VERSION,
        knowledge_id=kid,
        knowledge_content_sha256="a" * 64,
        reliability_state=state,
        confidence_breakdown=cb,
        revalidation_suggested=(state in {ReliabilityState.STALE, ReliabilityState.DISPUTED}),
        freshness_reasons=(),
        assessed_at="2026-12-19T12:00:00+00:00",
    )


def _obs(kid: str, version_range: str = ">=0.100,<1.0") -> ValidationObservation:
    ctx = ApplicabilityContext(framework="fastapi", framework_version_range=version_range)
    ind = compute_independence_key("proj-a", f"wf-{kid}")
    org = compute_project_origin_hash("proj-a")
    base = {
        "schema_version": VALIDATION_SCHEMA_VERSION,
        "observation_id": f"obs-{kid}",
        "knowledge_id": kid,
        "knowledge_content_sha256": "a" * 64,
        "source_kind": ValidationEvidenceSourceKind.M4_RESULT.value,
        "source_id": f"rep-{kid}",
        "source_sha256": "c" * 64,
        "independence_key": ind,
        "project_origin_hash": org,
        "scope": MemoryScope.PROJECT_LOCAL.value,
        "outcome": ValidationOutcome.SUPPORTS.value,
        "context": ctx.to_dict(),
        "summary": "Confirmed.",
    }
    return ValidationObservation(
        observation_id=f"obs-{kid}",
        schema_version=VALIDATION_SCHEMA_VERSION,
        knowledge_id=kid,
        knowledge_content_sha256="a" * 64,
        source_kind=ValidationEvidenceSourceKind.M4_RESULT,
        source_id=f"rep-{kid}",
        source_sha256="c" * 64,
        independence_key=ind,
        project_origin_hash=org,
        scope=MemoryScope.PROJECT_LOCAL,
        outcome=ValidationOutcome.SUPPORTS,
        context=ctx,
        summary="Confirmed.",
        observed_at="2026-12-19T11:00:00+00:00",
        observation_sha256=ValidationObservation.compute_sha256(base),
    )


class TestM17ValidationRetrievalE2E(unittest.TestCase):
    def test_experiments_a_through_g(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            proj = t / "proj"
            shared_dir = t / "shared"
            handle = create_project(proj, "M178Demo")
            pid = handle.metadata.project_id
            pstore = ProjectMemoryStore(proj)
            sstore = SharedKnowledgeStore(shared_dir)
            p_ov = ValidationOverlayStore(pstore.base_dir)
            s_ov = ValidationOverlayStore(sstore.base_dir)

            # Seed items for B (validated), C (unvalidated), D (disputed), E (stale), rejected
            i_val = _item("ki-val", project_id=pid)
            i_unv = _item("ki-unv", project_id=pid)
            i_disp = _item("ki-disp", project_id=pid)
            i_stale = _item("ki-stale", project_id=pid)
            i_rej = _item("ki-rej", project_id=pid)
            for x in (i_val, i_unv, i_disp, i_stale, i_rej):
                pstore.save_item(x)
            p_ov.save_assessment(_assess("ki-val", ReliabilityState.VALIDATED, KnowledgeConfidence.HIGH))
            p_ov.save_observation(_obs("ki-val", ">=0.100,<1.0"))
            p_ov.save_assessment(_assess("ki-disp", ReliabilityState.DISPUTED, KnowledgeConfidence.LOW))
            p_ov.save_contradiction(
                ContradictionRecord(
                    "ctr-d", VALIDATION_SCHEMA_VERSION, "ki-disp", ContradictionKind.GENUINE_CONTRADICTION,
                    "o1", "o2", "Conflict", False, None, "2026-12-19T11:00:00+00:00",
                )
            )
            p_ov.save_assessment(_assess("ki-stale", ReliabilityState.STALE, KnowledgeConfidence.LOW))
            p_ov.save_assessment(_assess("ki-rej", ReliabilityState.REJECTED, KnowledgeConfidence.LOW))

            sh_item = _item("sh-val", scope=MemoryScope.SHARED_GLOBAL, project_id=None)
            sstore.save_item(sh_item)

            q = RetrievalQuery(text="DELETE", framework_tags=("fastapi",))
            cur_ctx = CurrentEnvironmentContext(framework="fastapi", framework_version="0.166.0")

            # Experiment A: M16-only retrieval stays backward-compatible
            m16_res = retrieve_knowledge(q, project_store=pstore, expected_project_id=pid, shared_store=sstore)
            self.assertEqual(len(m16_res.project_local), 5)

            # Experiments B/C/D/E: Validation-aware default excludes DISPUTED, STALE, REJECTED
            vres = retrieve_with_validation(
                q,
                project_store=pstore,
                expected_project_id=pid,
                shared_store=sstore,
                project_overlay=p_ov,
                shared_overlay=s_ov,
                current_context=cur_ctx,
            )
            def_ids = [h.hit.item.knowledge_id for h in vres.project_local]
            self.assertEqual(sorted(def_ids), ["ki-unv", "ki-val"])
            val_hit = next(h for h in vres.project_local if h.hit.item.knowledge_id == "ki-val")
            self.assertIn("VALIDATED — APPLICABLE", val_hit.display_label)
            self.assertEqual(val_hit.calibrated_confidence, "high")
            # Original M16 item confidence NOT overwritten
            self.assertEqual(val_hit.hit.item.confidence, KnowledgeConfidence.LOW)
            unv_hit = next(h for h in vres.project_local if h.hit.item.knowledge_id == "ki-unv")
            self.assertIn("UNVALIDATED", unv_hit.display_label)

            # Opt-in disputed/stale visible with warnings; REJECTED still excluded
            vres_all = retrieve_with_validation(
                q,
                project_store=pstore,
                expected_project_id=pid,
                project_overlay=p_ov,
                current_context=cur_ctx,
                include_disputed=True,
                include_stale=True,
            )
            all_ids = [h.hit.item.knowledge_id for h in vres_all.project_local]
            self.assertIn("ki-disp", all_ids)
            self.assertIn("ki-stale", all_ids)
            self.assertNotIn("ki-rej", all_ids)
            disp_hit = next(h for h in vres_all.project_local if h.hit.item.knowledge_id == "ki-disp")
            self.assertIn("DISPUTED", disp_hit.display_label)

            # Experiment F: Missing overlay falls back safely with NO fabricated status
            vres_no_ov = retrieve_with_validation(q, project_store=pstore, expected_project_id=pid, project_overlay=None)
            self.assertTrue(all(h.reliability_state is None for h in vres_no_ov.project_local))
            self.assertTrue(all("UNAVAILABLE" in h.display_label for h in vres_no_ov.project_local))

            # Experiment G: M11 --use-memory integration & M4 verdict invariance
            sp = SourceSpan(0, 6, 1, 1, "delete")
            spec = ExpectedBehaviourSpec("S1", "a" * 64, "a" * 64, (AtomicRequirement("REQ-003", "Delete", None, (), ProvenancedClaim("delete", ProvenanceKind.EXPLICIT, sp), (ProvenancedClaim("204 then 404", ProvenanceKind.EXPLICIT, sp),), (), (), sp, RequirementStatus.CLEAR, ()),))
            rr = RequirementVerificationResult("REQ-003", "Delete", RequirementStatus.CLEAR, OracleVerdictKind.FAIL, ImplementationStatus.PARTIALLY_IMPLEMENTED, 1, 0, summary="200 != 404")
            vr = VerificationReport(report_id="r1", run_id="run1", spec_id="S1", original_text_sha256="a" * 64, normalized_text_sha256="a" * 64, overall_verdict=OracleVerdictKind.FAIL, counts_by_verdict={"fail": 1}, requirement_results=(rr,), global_invariant_results=(), trace_sequence_ids=("SEQ-1",))
            rec = RunRecord("wf-g", pid, WorkflowStatus.COMPLETED, "S1", ("a" * 64, "a" * 64), verification_report=vr)
            save_artifact(proj, ArtifactCategory.REQUIREMENTS, "spec", serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION)
            save_artifact(proj, ArtifactCategory.RUNS, "run_01", serialize_run_record(rec), schema_version=DOMAIN_SERIALIZATION_VERSION)
            fc = DiagnosticsService().capture_from_run(proj, "run_01")
            src = str(REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app")

            old_env = os.environ.get("FEATUREGUARD_KNOWLEDGE_DIR")
            os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = str(shared_dir)
            try:
                o1, e1 = io.StringIO(), io.StringIO()
                c1 = cli_main(["--json", "--project-path", str(proj), "diagnose", "workflow", fc.failure_case_id, "--source", src, "--spec", "spec"], stdout=o1, stderr=e1)
                o2, e2 = io.StringIO(), io.StringIO()
                c2 = cli_main(["--json", "--project-path", str(proj), "diagnose", "workflow", fc.failure_case_id, "--source", src, "--spec", "spec", "--use-memory", "--overwrite"], stdout=o2, stderr=e2)
            finally:
                if old_env is None:
                    os.environ.pop("FEATUREGUARD_KNOWLEDGE_DIR", None)
                else:
                    os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = old_env

            self.assertEqual(c1, 0, e1.getvalue())
            self.assertEqual(c2, 0, e2.getvalue())
            d1, d2 = json.loads(o1.getvalue()), json.loads(o2.getvalue())
            self.assertEqual(d1, {k: v for k, v in d2.items() if k != "historical_knowledge_advisory"})
            self.assertIn("historical_knowledge_advisory", d2)
            rec_json = json.loads((proj / "runs" / "run_01.json").read_text(encoding="utf-8"))
            self.assertEqual(rec_json["payload"]["verification_report"]["overall_verdict"], "fail")

    def test_m17_9_adversarial_regressions(self) -> None:
        from featureguard.knowledge import summarize_independent_observations

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            proj = t / "proj"
            shared_dir = t / "shared"
            handle = create_project(proj, "M179Audit")
            pid = handle.metadata.project_id
            pstore = ProjectMemoryStore(proj)
            p_ov = ValidationOverlayStore(pstore.base_dir)
            item = _item("ki-audit", project_id=pid)
            pstore.save_item(item)

            # 1. CLI --human-validated flag is rejected (cannot manufacture human validation)
            old_env = os.environ.get("FEATUREGUARD_KNOWLEDGE_DIR")
            os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = str(shared_dir)
            try:
                out, err = io.StringIO(), io.StringIO()
                code = cli_main(
                    ["--project-path", str(proj), "knowledge", "validate", "assess", "ki-audit", "--human-validated"],
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(code, 2)
                # Assess without persisted human validation keeps has_human_validation=False
                out2, err2 = io.StringIO(), io.StringIO()
                code2 = cli_main(
                    ["--json", "--project-path", str(proj), "knowledge", "validate", "assess", "ki-audit"],
                    stdout=out2,
                    stderr=err2,
                )
                self.assertEqual(code2, 0, err2.getvalue())
                self.assertFalse(json.loads(out2.getvalue())["confidence_breakdown"]["has_human_validation"])
            finally:
                if old_env is None:
                    os.environ.pop("FEATUREGUARD_KNOWLEDGE_DIR", None)
                else:
                    os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = old_env

            # 2. Copied evidence (same source_sha256) across 2 different project_ids counts as 1
            ctx = ApplicabilityContext(framework="fastapi", framework_version_range=">=0.100,<1.0")
            shared_sha = "d" * 64
            copied = []
            for p_name, o_id in (("proj-a", "obs-cp-1"), ("proj-b", "obs-cp-2")):
                ind = compute_independence_key(p_name, "wf-copied")
                org = compute_project_origin_hash(p_name)
                base = {
                    "schema_version": VALIDATION_SCHEMA_VERSION,
                    "observation_id": o_id,
                    "knowledge_id": "ki-audit",
                    "knowledge_content_sha256": item.content_sha256,
                    "source_kind": ValidationEvidenceSourceKind.M4_RESULT.value,
                    "source_id": "rep-copied",
                    "source_sha256": shared_sha,
                    "independence_key": ind,
                    "project_origin_hash": org,
                    "scope": MemoryScope.PROJECT_LOCAL.value,
                    "outcome": ValidationOutcome.SUPPORTS.value,
                    "context": ctx.to_dict(),
                    "summary": "Copied artifact.",
                }
                copied.append(
                    ValidationObservation(
                        observation_id=o_id,
                        schema_version=VALIDATION_SCHEMA_VERSION,
                        knowledge_id="ki-audit",
                        knowledge_content_sha256=item.content_sha256,
                        source_kind=ValidationEvidenceSourceKind.M4_RESULT,
                        source_id="rep-copied",
                        source_sha256=shared_sha,
                        independence_key=ind,
                        project_origin_hash=org,
                        scope=MemoryScope.PROJECT_LOCAL,
                        outcome=ValidationOutcome.SUPPORTS,
                        context=ctx,
                        summary="Copied artifact.",
                        observed_at="2026-12-19T11:00:00+00:00",
                        observation_sha256=ValidationObservation.compute_sha256(base),
                    )
                )
            summary = summarize_independent_observations(copied)
            self.assertEqual(summary.independent_supporting_count, 1)
            self.assertEqual(summary.distinct_project_count, 1)

            # 3. Corrupt M16 item count propagates through retrieve_with_validation
            (pstore.base_dir / "knowledge" / "corrupt-1.json").write_text("{not-json", encoding="utf-8")
            p_ov.save_assessment(_assess("ki-audit", ReliabilityState.VALIDATED, KnowledgeConfidence.MEDIUM))
            p_ov.save_observation(_obs("ki-audit", ">=0.100,<1.0"))
            incompat_ctx = CurrentEnvironmentContext(framework="fastapi", framework_version="2.0.0")
            vres = retrieve_with_validation(
                RetrievalQuery(text="DELETE", framework_tags=("fastapi",)),
                project_store=pstore,
                expected_project_id=pid,
                project_overlay=p_ov,
                current_context=incompat_ctx,
                include_stale=True,
            )
            self.assertEqual(vres.skipped_corrupt_count, 1)
            # 4. Incompatible item carries explicit INCOMPATIBLE label
            audit_hit = next(h for h in vres.project_local if h.hit.item.knowledge_id == "ki-audit")
            self.assertIn("INCOMPATIBLE", audit_hit.display_label)


if __name__ == "__main__":
    unittest.main()
