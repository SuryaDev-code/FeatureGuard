"""End-to-end M18.8 validation & audit tests using real Student Management examples."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from featureguard.cli.main import main as cli_main
from featureguard.coverage import (
    AssertionStrength,
    CoverageGapKind,
    EvidenceSufficiency,
    ScenarioCoverageProfile,
    analyze_assertion_group,
    build_coverage_matrix,
    detect_redundant_scenarios,
    prioritize_with_advisory_knowledge,
    serialize_coverage_matrix,
)
from featureguard.knowledge import (
    KNOWLEDGE_SCHEMA_VERSION,
    VALIDATION_SCHEMA_VERSION,
    ConfidenceBreakdown,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    ReliabilityState,
    ValidationAssessment,
    ValidationOverlayStore,
)
from featureguard.models import ExecutionTrace, StepObservation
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
    serialize_run_record,
    serialize_spec,
)
from featureguard.services.models import RunRecord

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPLETE_APP = REPO_ROOT / "examples" / "student_management" / "complete" / "app"
IMPERFECT_APP = REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app"


def _spec() -> ExpectedBehaviourSpec:
    sp = SourceSpan(0, 6, 1, 1, "action")
    return ExpectedBehaviourSpec(
        "SPEC-SM",
        "a" * 64,
        "a" * 64,
        (
            AtomicRequirement(
                "REQ-001", "Create student", None, (),
                ProvenancedClaim("create", ProvenanceKind.EXPLICIT, sp),
                (
                    ProvenancedClaim("returns 201", ProvenanceKind.EXPLICIT, sp),
                    ProvenancedClaim("persists student fields", ProvenanceKind.EXPLICIT, sp),
                ),
                (), (), sp, RequirementStatus.CLEAR, (),
            ),
            AtomicRequirement(
                "REQ-002", "Delete student", None, (),
                ProvenancedClaim("delete", ProvenanceKind.EXPLICIT, sp),
                (ProvenancedClaim("returns 204 then GET 404", ProvenanceKind.EXPLICIT, sp),),
                (), (), sp, RequirementStatus.CLEAR, (),
            ),
        ),
    )


def _seed_knowledge(proj: Path, pid: str) -> tuple[ProjectMemoryStore, ValidationOverlayStore]:
    pstore = ProjectMemoryStore(proj)
    ov = ValidationOverlayStore(pstore.base_dir)
    for kid, state in (
        ("ki-val", ReliabilityState.VALIDATED),
        ("ki-disp", ReliabilityState.DISPUTED),
        ("ki-stale", ReliabilityState.STALE),
        ("ki-rej", ReliabilityState.REJECTED),
    ):
        prov = KnowledgeProvenance(pid, ("fastapi",), (KnowledgeSource("exp", "e1", "a" * 64, "2026-12-19T10:00:00+00:00"),), "b" * 64)
        payload = {
            "schema_version": KNOWLEDGE_SCHEMA_VERSION,
            "knowledge_id": kid,
            "scope": MemoryScope.PROJECT_LOCAL.value,
            "category": KnowledgeCategory.DEFECT_PATTERN.value,
            "title": "Delete persistence defect",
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
                kid, KNOWLEDGE_SCHEMA_VERSION, MemoryScope.PROJECT_LOCAL,
                KnowledgeCategory.DEFECT_PATTERN, "Delete persistence defect",
                "Check GET 404 after DELETE 204.", ("delete",), ("fastapi",),
                ("GET 404 after DELETE 204",), ("Advisory",), KnowledgeConfidence.LOW,
                KnowledgeValidationStatus.VALIDATED_DETERMINISTIC, prov, 1, None, (),
                KnowledgeItem.compute_sha256(payload), True,
            )
        )
        cb = ConfidenceBreakdown(
            KnowledgeConfidence.HIGH if state is ReliabilityState.VALIDATED else KnowledgeConfidence.LOW,
            2, 2, 0, 2, True, state is ReliabilityState.STALE, state is ReliabilityState.DISPUTED, ("audit",),
        )
        ov.save_assessment(
            ValidationAssessment(
                f"va-{kid}", VALIDATION_SCHEMA_VERSION, kid, "a" * 64,
                state, cb, state in {ReliabilityState.DISPUTED, ReliabilityState.STALE},
                (), "2026-12-19T12:00:00+00:00",
            )
        )
    return pstore, ov


def _run_cli(argv: list[str], *, shared_dir: Path) -> tuple[int, str, str]:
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


class TestM18EndToEndAudit(unittest.TestCase):
    def test_complete_vs_imperfect_examples_and_full_audit(self) -> None:
        spec = _spec()
        # Complete: both claims of REQ-001 covered (strong + weak), REQ-002 covered (directional delta)
        a1 = OracleAssertion("A-1", "expected_outcomes[0]", "SEQ-1", "s1", AssertionKind.HTTP_STATUS, requirement_id="REQ-001", expected=201)
        a2 = OracleAssertion("A-2", "expected_outcomes[1]", "SEQ-1", "s1", AssertionKind.JSON_FIELD_EQUALS, requirement_id="REQ-001", json_path="$.name", expected="Alice")
        a3 = OracleAssertion("A-3", "expected_outcomes[0]", "SEQ-2", "s2", AssertionKind.STATE_DELTA_CHECK, requirement_id="REQ-002", baseline_step_id="s1", json_path="$.count", expected={"op": "decremented"})
        mapping_complete = OracleMapping(
            "SPEC-SM",
            (
                RequirementBinding("REQ-001", (SequenceStepScope("SEQ-1", ("s1",)),), target_assertions=(a1, a2)),
                RequirementBinding("REQ-002", (SequenceStepScope("SEQ-2", ("s2",), setup_step_ids=("s1",)),), target_assertions=(a3,)),
            ),
        )
        vr_complete = VerificationReport(
            report_id="rep-c", spec_id="SPEC-SM", original_text_sha256="a" * 64,
            normalized_text_sha256="a" * 64, run_id="run-c",
            requirement_results=(
                RequirementVerificationResult(
                    "REQ-001", "Create student", RequirementStatus.CLEAR, OracleVerdictKind.PASS,
                    ImplementationStatus.IMPLEMENTED, 2, 0,
                    target_assertion_results=(
                        AssertionResult("A-1", "expected_outcomes[0]", OracleVerdictKind.PASS, "201", EvidenceCitation("SEQ-1", "s1", 201)),
                        AssertionResult("A-2", "expected_outcomes[1]", OracleVerdictKind.PASS, "eq", EvidenceCitation("SEQ-1", "s1", 201)),
                    ),
                ),
                RequirementVerificationResult(
                    "REQ-002", "Delete student", RequirementStatus.CLEAR, OracleVerdictKind.PASS,
                    ImplementationStatus.IMPLEMENTED, 1, 0,
                    target_assertion_results=(
                        AssertionResult("A-3", "expected_outcomes[0]", OracleVerdictKind.PASS, "dec", EvidenceCitation("SEQ-2", "s2", 200)),
                    ),
                ),
            ),
            global_invariant_results=(), overall_verdict=OracleVerdictKind.PASS,
            counts_by_verdict={"pass": 2}, trace_sequence_ids=("SEQ-1", "SEQ-2"),
        )
        tr1 = ExecutionTrace("SEQ-1", [StepObservation("s1", "POST /students", 201, {"name": "Alice"})])
        tr2 = ExecutionTrace("SEQ-2", [StepObservation("s1", "GET /students", 200, {"count": 1}), StepObservation("s2", "GET /students", 200, {"count": 0})])

        m_complete = build_coverage_matrix(spec, vr_complete, oracle_mapping=mapping_complete, traces=[tr1, tr2])
        self.assertTrue(all(r.evidence_sufficiency is EvidenceSufficiency.SUFFICIENT for r in m_complete.requirements))
        self.assertEqual(m_complete.requirements[0].weak_assertion_count, 1)
        self.assertEqual(m_complete.requirements[0].strong_assertion_count, 1)
        self.assertEqual(m_complete.requirements[1].strong_assertion_count, 1)

        # Imperfect: only weak HTTP_STATUS on REQ-001[0], REQ-002 unexercised (M4 PASS on REQ-001, M18 PARTIAL)
        vr_imp = VerificationReport(
            report_id="rep-i", spec_id="SPEC-SM", original_text_sha256="a" * 64,
            normalized_text_sha256="a" * 64, run_id="run-i",
            requirement_results=(
                RequirementVerificationResult(
                    "REQ-001", "Create student", RequirementStatus.CLEAR, OracleVerdictKind.PASS,
                    ImplementationStatus.IMPLEMENTED, 2, 0,
                    target_assertion_results=(
                        AssertionResult("A-1", "expected_outcomes[0]", OracleVerdictKind.PASS, "201", EvidenceCitation("SEQ-1", "s1", 201)),
                    ),
                ),
            ),
            global_invariant_results=(), overall_verdict=OracleVerdictKind.PASS,
            counts_by_verdict={"pass": 1}, trace_sequence_ids=("SEQ-1",),
        )
        m_imp = build_coverage_matrix(spec, vr_imp, oracle_mapping=mapping_complete, traces=[tr1])
        self.assertEqual(m_imp.requirements[0].m4_verdict, "pass")
        self.assertEqual(m_imp.requirements[0].evidence_sufficiency, EvidenceSufficiency.PARTIAL)
        self.assertEqual(m_imp.requirements[1].evidence_sufficiency, EvidenceSufficiency.UNEXERCISED)
        self.assertEqual(serialize_coverage_matrix(m_imp), serialize_coverage_matrix(m_imp))

        # Assertion group audit: duplicates never inflate strength
        dup = OracleAssertion("A-1-DUP", "expected_outcomes[0]", "SEQ-1", "s1", AssertionKind.HTTP_STATUS, requirement_id="REQ-001", expected=201)
        ga = analyze_assertion_group([a1, dup])
        self.assertEqual(ga.strongest, AssertionStrength.WEAK)
        self.assertEqual(len(ga.redundant_assertion_ids), 1)

        # CLI E2E against both real Student Management source directories + M16/M17 advisory filtering
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            shared = Path(tmp) / "shared"
            handle = create_project(proj, "M188Audit")
            pid = handle.metadata.project_id
            save_artifact(proj, ArtifactCategory.REQUIREMENTS, "spec", serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION)
            save_artifact(proj, ArtifactCategory.RUNS, "run_imp", serialize_run_record(RunRecord("wf-i", pid, WorkflowStatus.COMPLETED, "SPEC-SM", ("a" * 64, "a" * 64), verification_report=vr_imp)), schema_version=DOMAIN_SERIALIZATION_VERSION)
            pstore, ov = _seed_knowledge(proj, pid)

            c_c, o_c, e_c = _run_cli(["--json", "--project-path", str(proj), "coverage", "analyze", "--spec", "spec", "--run", "run_imp", "--source", str(COMPLETE_APP), "--plan", "--use-memory"], shared_dir=shared)
            c_i, o_i, e_i = _run_cli(["--json", "--project-path", str(proj), "coverage", "analyze", "--spec", "spec", "--run", "run_imp", "--source", str(IMPERFECT_APP), "--plan", "--use-memory"], shared_dir=shared)
            self.assertEqual(c_c, 0, e_c)
            self.assertEqual(c_i, 0, e_i)
            dc, di = json.loads(o_c), json.loads(o_i)
            hint_ids = {h["knowledge_id"] for h in di["historical_knowledge_advisory"]}
            self.assertIn("ki-val", hint_ids)
            self.assertNotIn("ki-disp", hint_ids)
            self.assertNotIn("ki-stale", hint_ids)
            self.assertNotIn("ki-rej", hint_ids)
            # Persistence-gap warning explicitly emitted in CLI JSON output
            self.assertEqual(di["assertion_meta_status"], "unavailable_not_persisted")
            self.assertTrue(any("not persisted" in w for w in di["warnings"]))
            self.assertEqual(dc["matrix"]["requirements"][0]["m4_verdict"], "pass")

            # Planner redundancy & advisory-only invariant
            s1 = ScenarioCoverageProfile("SCN-1", frozenset({"REQ-002:expected_outcomes[0]"}), frozenset({"t_del"}), frozenset(), frozenset(), frozenset({"sig-d"}), ("s1",))
            s1_dup = ScenarioCoverageProfile("SCN-2", frozenset({"REQ-002:expected_outcomes[0]"}), frozenset({"t_del"}), frozenset(), frozenset(), frozenset({"sig-d"}), ("s1",))
            self.assertEqual(len(detect_redundant_scenarios([s1, s1_dup])), 1)
            plan = prioritize_with_advisory_knowledge([s1, s1_dup], m_imp, project_store=pstore, expected_project_id=pid, project_overlay=ov, query_text="delete", framework_tags=("fastapi",))
            self.assertTrue(all(h.hypothesis_only for h in plan.advisory_hints))
            self.assertIn(CoverageGapKind.UNEXERCISED_CLAIM, {g.kind for g in m_imp.gaps})


if __name__ == "__main__":
    unittest.main()
