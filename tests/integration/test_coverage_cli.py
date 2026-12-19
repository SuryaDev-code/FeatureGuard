"""Integration tests for M18.7 CoverageService & ``featureguard coverage analyze`` CLI."""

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
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
)
from featureguard.oracle.models import (
    AssertionResult,
    EvidenceCitation,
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
    serialize_run_record,
    serialize_spec,
)
from featureguard.services.models import RunRecord

REPO_ROOT = Path(__file__).resolve().parents[2]


def _seed_workspace(proj: Path) -> str:
    handle = create_project(proj, "CovCLIDemo")
    pid = handle.metadata.project_id
    sp = SourceSpan(0, 6, 1, 1, "action")
    req1 = AtomicRequirement(
        "REQ-001", "Create student", None, (),
        ProvenancedClaim("create", ProvenanceKind.EXPLICIT, sp),
        (
            ProvenancedClaim("201 created", ProvenanceKind.EXPLICIT, sp),
            ProvenancedClaim("persisted id", ProvenanceKind.EXPLICIT, sp),
        ),
        (), (), sp, RequirementStatus.CLEAR, (),
    )
    req2 = AtomicRequirement(
        "REQ-002", "Delete student", None, (),
        ProvenancedClaim("delete", ProvenanceKind.EXPLICIT, sp),
        (ProvenancedClaim("204 then 404", ProvenanceKind.EXPLICIT, sp),),
        (), (), sp, RequirementStatus.CLEAR, (),
    )
    spec = ExpectedBehaviourSpec("SPEC-1", "a" * 64, "a" * 64, (req1, req2))
    ar = AssertionResult(
        "AST-1", "expected_outcomes[0]", OracleVerdictKind.PASS, "201 matched.",
        evidence=EvidenceCitation("SEQ-1", "s1", status_code=201),
    )
    rr1 = RequirementVerificationResult(
        "REQ-001", "Create student", RequirementStatus.CLEAR, OracleVerdictKind.PASS,
        ImplementationStatus.IMPLEMENTED, 2, 0, target_assertion_results=(ar,),
    )
    vr = VerificationReport(
        report_id="rep-1", spec_id="SPEC-1", original_text_sha256="a" * 64,
        normalized_text_sha256="a" * 64, run_id="run-1", requirement_results=(rr1,),
        global_invariant_results=(), overall_verdict=OracleVerdictKind.PASS,
        counts_by_verdict={"pass": 1}, trace_sequence_ids=("SEQ-1",),
    )
    rec = RunRecord("wf-1", pid, WorkflowStatus.COMPLETED, "SPEC-1", ("a" * 64, "a" * 64), verification_report=vr)
    save_artifact(proj, ArtifactCategory.REQUIREMENTS, "spec", serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION)
    save_artifact(proj, ArtifactCategory.RUNS, "run_01", serialize_run_record(rec), schema_version=DOMAIN_SERIALIZATION_VERSION)

    pstore = ProjectMemoryStore(proj)
    prov = KnowledgeProvenance(pid, ("fastapi",), (KnowledgeSource("exp", "e1", "a" * 64, "2026-12-19T10:00:00+00:00"),), "b" * 64)
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": "ki-cov-1",
        "scope": MemoryScope.PROJECT_LOCAL.value,
        "category": KnowledgeCategory.DEFECT_PATTERN.value,
        "title": "DELETE missing state mutation",
        "summary": "Check GET 404 after DELETE 204.",
        "pattern_tags": ["delete"],
        "framework_tags": ["fastapi"],
        "recommended_checks": ["GET 404 after DELETE 204"],
        "limitations": ["Advisory"],
        "confidence": KnowledgeConfidence.LOW.value,
        "validation_status": KnowledgeValidationStatus.VALIDATED_DETERMINISTIC.value,
        "provenance": prov.to_dict(),
        "revision": 1,
        "supersedes_id": None,
        "relationships": [],
        "advisory_only": True,
    }
    pstore.save_item(
        KnowledgeItem(
            "ki-cov-1", KNOWLEDGE_SCHEMA_VERSION, MemoryScope.PROJECT_LOCAL,
            KnowledgeCategory.DEFECT_PATTERN, "DELETE missing state mutation",
            "Check GET 404 after DELETE 204.", ("delete",), ("fastapi",),
            ("GET 404 after DELETE 204",), ("Advisory",), KnowledgeConfidence.LOW,
            KnowledgeValidationStatus.VALIDATED_DETERMINISTIC, prov, 1, None, (),
            KnowledgeItem.compute_sha256(payload), True,
        )
    )
    return pid


def _cli(argv: list[str], *, shared_dir: Path) -> tuple[int, str, str]:
    old = os.environ.get("FEATUREGUARD_KNOWLEDGE_DIR")
    os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = str(shared_dir)
    out, err = io.StringIO(), io.StringIO()
    try:
        code = cli_main(argv, stdout=out, stderr=err)
    finally:
        if old is None:
            os.environ.pop("FEATUREGUARD_KNOWLEDGE_DIR", None)
        else:
            os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = old
    return code, out.getvalue(), err.getvalue()


class TestCoverageCLI(unittest.TestCase):
    def test_analyze_text_json_source_memory_and_m4_invariance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            shared = Path(tmp) / "shared"
            _seed_workspace(proj)
            src = str(REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app")

            # Human-readable output with explicit labels
            c_txt, out_txt, err_txt = _cli(
                ["--project-path", str(proj), "coverage", "analyze", "--spec", "spec", "--run", "run_01", "--source", src, "--plan", "--use-memory"],
                shared_dir=shared,
            )
            self.assertEqual(c_txt, 0, err_txt)
            self.assertIn("M4 VERDICT: PASS", out_txt)
            self.assertIn("M18 SUFFICIENCY: PARTIAL", out_txt)
            self.assertIn("M18 SUFFICIENCY: UNEXERCISED", out_txt)
            self.assertIn("HISTORICAL KNOWLEDGE: ADVISORY ONLY", out_txt)

            # JSON output without vs with --use-memory preserves matrix & M4 verdicts verbatim
            c1, o1, e1 = _cli(["--json", "--project-path", str(proj), "coverage", "analyze", "--spec", "spec", "--run", "run_01"], shared_dir=shared)
            c2, o2, e2 = _cli(["--json", "--project-path", str(proj), "coverage", "analyze", "--spec", "spec", "--run", "run_01", "--plan", "--use-memory"], shared_dir=shared)
            self.assertEqual(c1, 0, e1)
            self.assertEqual(c2, 0, e2)
            d1, d2 = json.loads(o1), json.loads(o2)
            self.assertEqual(d1["matrix"], d2["matrix"])
            self.assertTrue(d2["advisory_only"])
            self.assertTrue(all(h["hypothesis_only"] for h in d2["historical_knowledge_advisory"]))

            # Missing artifacts / invalid workspace return non-zero
            c_miss_spec, _, _ = _cli(["--project-path", str(proj), "coverage", "analyze", "--spec", "missing", "--run", "run_01"], shared_dir=shared)
            self.assertNotEqual(c_miss_spec, 0)
            c_miss_run, _, _ = _cli(["--project-path", str(proj), "coverage", "analyze", "--spec", "spec", "--run", "missing"], shared_dir=shared)
            self.assertNotEqual(c_miss_run, 0)
            c_bad_proj, _, _ = _cli(["--project-path", str(Path(tmp) / "no_proj"), "coverage", "analyze", "--spec", "spec", "--run", "run_01"], shared_dir=shared)
            self.assertNotEqual(c_bad_proj, 0)


if __name__ == "__main__":
    unittest.main()
