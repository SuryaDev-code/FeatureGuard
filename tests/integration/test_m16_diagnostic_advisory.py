"""End-to-end integration tests for M16.6 advisory M11 hook & Experiments A-E."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from featureguard.cli.main import main as cli_main
from featureguard.knowledge import (
    KNOWLEDGE_SCHEMA_VERSION,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    PromotionApproval,
    SharedKnowledgeStore,
    capture_experience,
    extract_knowledge_items,
    promote_to_shared,
    revoke_knowledge_item,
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
    KnowledgeService,
    serialize_run_record,
    serialize_spec,
)
from featureguard.services.diagnostics_service import HISTORICAL_KNOWLEDGE_LABEL
from featureguard.services.models import RunRecord

REPO_ROOT = Path(__file__).resolve().parents[2]


def _seed_imperfect_run(proj: Path) -> tuple[str, str]:
    sp = SourceSpan(0, 6, 1, 1, "delete")
    spec = ExpectedBehaviourSpec(
        spec_id="SPEC-M166",
        original_text_sha256="a" * 64,
        normalized_text_sha256="a" * 64,
        requirements=(
            AtomicRequirement(
                "REQ-003",
                "Delete student",
                None,
                (),
                ProvenancedClaim("delete existing student", ProvenanceKind.EXPLICIT, sp),
                (ProvenancedClaim("204 then 404", ProvenanceKind.EXPLICIT, sp),),
                (),
                (),
                sp,
                RequirementStatus.CLEAR,
                (),
            ),
        ),
    )
    rr = RequirementVerificationResult(
        requirement_id="REQ-003",
        title="Delete student",
        spec_status=RequirementStatus.CLEAR,
        verdict=OracleVerdictKind.FAIL,
        implementation_status=ImplementationStatus.PARTIALLY_IMPLEMENTED,
        authoritative_claim_count=1,
        non_authoritative_claim_count=0,
        summary="GET returned 200 instead of 404.",
    )
    vr = VerificationReport(
        report_id="rep-m166",
        run_id="run-m166",
        spec_id="SPEC-M166",
        original_text_sha256="a" * 64,
        normalized_text_sha256="a" * 64,
        overall_verdict=OracleVerdictKind.FAIL,
        counts_by_verdict={"fail": 1},
        requirement_results=(rr,),
        global_invariant_results=(),
        trace_sequence_ids=("SEQ-1",),
    )
    rec = RunRecord(
        workflow_id="wf-m166",
        project_id="proj-m166",
        status=WorkflowStatus.COMPLETED,
        spec_id="SPEC-M166",
        spec_hashes=("a" * 64, "a" * 64),
        verification_report=vr,
    )
    save_artifact(proj, ArtifactCategory.REQUIREMENTS, "spec", serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION)
    save_artifact(proj, ArtifactCategory.RUNS, "run_01", serialize_run_record(rec), schema_version=DOMAIN_SERIALIZATION_VERSION)
    diag = DiagnosticsService()
    fc = diag.capture_from_run(proj, "run_01")
    return fc.failure_case_id, "run_01"


def _make_item(
    kid: str,
    *,
    scope: MemoryScope,
    project_id: str | None,
    title: str,
    summary: str,
    tags: tuple[str, ...],
    status: KnowledgeValidationStatus,
) -> KnowledgeItem:
    prov = KnowledgeProvenance(
        project_id=project_id,
        framework_tags=("fastapi",),
        sources=(
            KnowledgeSource(
                source_kind="experience_record",
                artifact_id="exp-1",
                artifact_sha256="b" * 64,
                recorded_at="2026-12-19T10:00:00+00:00",
            ),
        ),
        origin_sha256="c" * 64,
    )
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": kid,
        "scope": scope.value,
        "category": KnowledgeCategory.DEFECT_PATTERN.value,
        "title": title,
        "summary": summary,
        "pattern_tags": list(tags),
        "framework_tags": ["fastapi"],
        "recommended_checks": ["Follow DELETE 204 with GET expecting 404."],
        "limitations": ["Advisory only."],
        "confidence": KnowledgeConfidence.MEDIUM.value,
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
        title=title,
        summary=summary,
        pattern_tags=tags,
        framework_tags=("fastapi",),
        recommended_checks=("Follow DELETE 204 with GET expecting 404.",),
        limitations=("Advisory only.",),
        confidence=KnowledgeConfidence.MEDIUM,
        validation_status=status,
        provenance=prov,
        revision=1,
        supersedes_id=None,
        relationships=(),
        content_sha256=KnowledgeItem.compute_sha256(payload),
        advisory_only=True,
    )


def _run_cli(args: list[str], *, shared_dir: Path) -> tuple[int, dict[str, object]]:
    old = os.environ.get("FEATUREGUARD_KNOWLEDGE_DIR")
    os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = str(shared_dir)
    out = io.StringIO()
    err = io.StringIO()
    try:
        code = cli_main(args, stdout=out, stderr=err)
    finally:
        if old is None:
            os.environ.pop("FEATUREGUARD_KNOWLEDGE_DIR", None)
        else:
            os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = old
    raw_out = out.getvalue()
    return code, json.loads(raw_out) if raw_out.strip() else {}


class TestM16DiagnosticAdvisory(unittest.TestCase):
    def test_experiments_a_through_e_and_m4_invariance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            shared_dir = Path(tmp) / "shared"
            handle = create_project(proj, "M166Demo")
            fc_id, _ = _seed_imperfect_run(proj)
            src = str(REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app")

            # Experiment A: --use-memory omitted (baseline, no advisory key)
            code_a, data_a = _run_cli(
                ["--json", "--project-path", str(proj), "diagnose", "workflow", fc_id, "--source", src, "--spec", "spec"],
                shared_dir=shared_dir,
            )
            self.assertEqual(code_a, 0)
            self.assertNotIn("historical_knowledge_advisory", data_a)

            # Seed project-local knowledge from imperfect defect + irrelevant item
            pstore = ProjectMemoryStore(proj)
            sstore = SharedKnowledgeStore(shared_dir)
            exp = capture_experience(
                project_id=handle.metadata.project_id,
                recorded_at="2026-12-19T10:00:00+00:00",
                localization_report=SimpleNamespace(
                    assessments=(SimpleNamespace(gaps=(SimpleNamespace(kind=SimpleNamespace(value="missing_state_mutation")),)),)
                ),
            )
            pstore.save_experience(exp)
            local_item = extract_knowledge_items(exp)[0]
            pstore.save_item(local_item)

            irrel = _make_item(
                "ki-irrel",
                scope=MemoryScope.PROJECT_LOCAL,
                project_id=handle.metadata.project_id,
                title="SMTP TLS certificate pinning",
                summary="Validate mail server certificates.",
                tags=("smtp", "email"),
                status=KnowledgeValidationStatus.VALIDATED_DETERMINISTIC,
            )
            pstore.save_item(irrel)

            # Experiment B: Project-local enabled (M4 workflow & steps identical!)
            code_b, data_b = _run_cli(
                ["--json", "--project-path", str(proj), "diagnose", "workflow", fc_id, "--source", src, "--spec", "spec", "--use-memory", "--overwrite"],
                shared_dir=shared_dir,
            )
            self.assertEqual(code_b, 0)
            self.assertEqual(data_a["steps"], data_b["steps"])
            adv_b = data_b["historical_knowledge_advisory"]
            self.assertEqual(adv_b["label"], HISTORICAL_KNOWLEDGE_LABEL)  # type: ignore[index]
            self.assertEqual(adv_b["status"], "ok")  # type: ignore[index]
            # Experiment D: Irrelevant SMTP item is NOT returned
            local_ids = [h["knowledge_id"] for h in adv_b["project_local"]]  # type: ignore[index]
            self.assertNotIn("ki-irrel", local_ids)

            # Experiment C: Approved shared knowledge appears separately with no project_id
            approved = PromotionApproval(
                knowledge_id=local_item.knowledge_id,
                content_sha256=local_item.content_sha256,
                approved_by="alice",
                approved=True,
                reason="Reusable DELETE state check",
            )
            sh_item = promote_to_shared(local_item, approval=approved, shared_store=sstore)

            # Experiment E: Unreviewed & revoked shared items excluded
            sh_unrev = _make_item(
                "sh-unrev",
                scope=MemoryScope.SHARED_GLOBAL,
                project_id=None,
                title="DELETE state mutation unreviewed",
                summary="Should never appear.",
                tags=("delete", "state_mutation"),
                status=KnowledgeValidationStatus.CANDIDATE_UNREVIEWED,
            )
            sstore.save_item(sh_unrev)
            sh_rev_src = _make_item(
                "sh-rev",
                scope=MemoryScope.SHARED_GLOBAL,
                project_id=None,
                title="DELETE state mutation revoked",
                summary="Should never appear.",
                tags=("delete", "state_mutation"),
                status=KnowledgeValidationStatus.HUMAN_APPROVED,
            )
            sstore.save_item(sh_rev_src)
            revoke_knowledge_item(sh_rev_src, store=sstore, actor="alice", reason="obsolete")

            diag = DiagnosticsService()
            hints = diag.retrieve_advisory_hints(
                proj,
                fc_id,
                query_text="DELETE state mutation",
                knowledge_service=KnowledgeService(shared_dir=shared_dir),
            )
            self.assertEqual(hints["status"], "ok")
            shared_ids = [h["knowledge_id"] for h in hints["shared"]]
            self.assertIn(sh_item.knowledge_id, shared_ids)
            self.assertNotIn("sh-unrev", shared_ids)
            self.assertNotIn("sh-rev", shared_ids)
            self.assertTrue(all(h["hypothesis_only"] is True for h in hints["shared"]))

            # Failure handling: broken knowledge service fails safely without raising
            class _BrokenKnowledge:
                def search(self, *args: object, **kwargs: object) -> None:
                    raise RuntimeError("disk offline")

            err_hints = diag.retrieve_advisory_hints(
                proj,
                fc_id,
                query_text="DELETE",
                knowledge_service=_BrokenKnowledge(),
            )
            self.assertEqual(err_hints["status"], "error")
            self.assertEqual(err_hints["project_local"], [])
            self.assertEqual(err_hints["shared"], [])
            self.assertTrue(any("disk offline" in w for w in err_hints["warnings"]))

            # M4 verdict on original RunRecord remains strictly untouched
            rec_after = json.loads((proj / "runs" / "run_01.json").read_text(encoding="utf-8"))
            self.assertEqual(rec_after["payload"]["verification_report"]["overall_verdict"], "fail")


if __name__ == "__main__":
    unittest.main()
