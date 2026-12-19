"""Unit and benchmark tests for M10.6 Requirement-to-Code Evidence Mapping."""

from __future__ import annotations

import hashlib
from pathlib import Path

from featureguard.code_intel import (
    EVIDENCE_MAPPER_VERSION,
    EvidenceGapKind,
    EvidenceMappingLimits,
    EvidenceMappingReport,
    EvidenceTier,
    build_call_graph,
    build_codebase_index,
    build_data_flow_graph,
    build_execution_paths,
    map_requirements_to_code_evidence,
)
from featureguard.oracle.models import (
    AssertionResult,
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.requirements.models import (
    AmbiguityFlag,
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_file(base: Path, rel: str, content: str) -> Path:
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def _make_req(
    req_id: str,
    title: str,
    action: str,
    *,
    status: RequirementStatus = RequirementStatus.CLEAR,
    ambiguities: tuple[AmbiguityFlag, ...] = (),
) -> AtomicRequirement:
    span = SourceSpan(char_start=0, char_end=len(action), line_start=1, line_end=1, excerpt=action)
    return AtomicRequirement(
        requirement_id=req_id,
        title=title,
        actor=None,
        preconditions=(),
        action=ProvenancedClaim(text=action, provenance=ProvenanceKind.EXPLICIT, source_span=span),
        expected_outcomes=(),
        constraints=(),
        invariants=(),
        source_span=span,
        status=status,
        ambiguities=ambiguities,
    )


def _make_spec(spec_id: str, reqs: tuple[AtomicRequirement, ...]) -> ExpectedBehaviourSpec:
    digest = hashlib.sha256(spec_id.encode("utf-8")).hexdigest()
    return ExpectedBehaviourSpec(
        spec_id=spec_id,
        original_text_sha256=digest,
        normalized_text_sha256=digest,
        requirements=reqs,
    )


class TestEvidenceTiersAndM4Boundary:
    def test_tiers_ambiguity_missing_evidence_and_m4_preservation(self, tmp_path: Path) -> None:
        _write_file(
            tmp_path,
            "svc.py",
            """
raise RuntimeError("MUST NEVER EXECUTE")

def ping_health() -> str:
    return "ok"

def cancel_order(order_id: str, orders: dict[str, str]) -> bool:
    if order_id not in orders:
        raise ValueError("not found")
    orders.pop(order_id)
    return True
""",
        )

        idx = build_codebase_index(tmp_path)
        cg = build_call_graph(idx, tmp_path)
        dfg = build_data_flow_graph(idx, cg, tmp_path)
        ep = build_execution_paths(idx, cg, dfg, tmp_path)

        spec = _make_spec(
            "SPEC-1",
            (
                _make_req("REQ-001", "Ping health", "check ping health endpoint"),
                _make_req("REQ-002", "Cancel order", "cancel order and remove from orders rejecting missing"),
                _make_req("REQ-003", "Export billing", "generate pdf invoice ledger"),
                _make_req(
                    "REQ-004",
                    "Vague rule",
                    "handle edge cases appropriately",
                    status=RequirementStatus.NEEDS_CLARIFICATION,
                    ambiguities=(
                        AmbiguityFlag(
                            code="VAGUE",
                            message="Ambiguous wording.",
                            question_for_user="Which edge cases should be rejected?",
                        ),
                    ),
                ),
            ),
        )

        # Attach an authoritative M4 FAIL verdict for REQ-002 to prove mapper never overrides M4
        vr = VerificationReport(
            report_id="VR-1",
            spec_id="SPEC-1",
            original_text_sha256=spec.original_text_sha256,
            normalized_text_sha256=spec.normalized_text_sha256,
            run_id="RUN-1",
            requirement_results=(
                RequirementVerificationResult(
                    requirement_id="REQ-002",
                    title="Cancel order",
                    spec_status=RequirementStatus.CLEAR,
                    verdict=OracleVerdictKind.FAIL,
                    implementation_status=ImplementationStatus.MISSING,
                    authoritative_claim_count=1,
                    non_authoritative_claim_count=0,
                    target_assertion_results=(
                        AssertionResult(
                            assertion_id="A-1",
                            claim_ref="REQ-002.action",
                            verdict=OracleVerdictKind.FAIL,
                            reason="Expected 204 got 500",
                        ),
                    ),
                ),
            ),
            global_invariant_results=(),
            overall_verdict=OracleVerdictKind.FAIL,
            counts_by_verdict={"fail": 1},
        )

        report = map_requirements_to_code_evidence(
            spec, idx, cg, dfg, ep, verification_report=vr
        )
        assert isinstance(report, EvidenceMappingReport)
        assert report.schema_version == EVIDENCE_MAPPER_VERSION

        # Static tier must NEVER be RUNTIME_CONFIRMED
        for a in report.assessments:
            assert a.advisory is True
            assert a.highest_static_tier != EvidenceTier.RUNTIME_CONFIRMED

        t1 = report.assessment_for_requirement("REQ-001")
        assert t1 is not None
        assert t1.highest_static_tier == EvidenceTier.RELEVANT_LOCATION_FOUND
        assert t1.runtime_verdict_ref is None
        assert any(g.kind == EvidenceGapKind.RUNTIME_EVIDENCE_UNAVAILABLE for g in t1.gaps)

        t3 = report.assessment_for_requirement("REQ-002")
        assert t3 is not None
        assert t3.highest_static_tier == EvidenceTier.CONDITION_STRUCTURALLY_REPRESENTED
        assert t3.runtime_verdict_ref is not None
        assert t3.runtime_verdict_ref.verdict == OracleVerdictKind.FAIL
        assert t3.runtime_verdict_ref.implementation_status == ImplementationStatus.MISSING
        assert t3.runtime_verdict_ref.failed_assertion_ids == ("A-1",)
        assert any(g.kind == EvidenceGapKind.RUNTIME_VERIFICATION_FAILED for g in t3.gaps)

        none_a = report.assessment_for_requirement("REQ-003")
        assert none_a is not None
        assert none_a.highest_static_tier == EvidenceTier.NONE
        assert any(g.kind == EvidenceGapKind.NO_CODE_LOCATION for g in none_a.gaps)

        amb = report.assessment_for_requirement("REQ-004")
        assert amb is not None
        assert any(g.kind == EvidenceGapKind.AMBIGUOUS_REQUIREMENT for g in amb.gaps)
        assert amb.is_complete is False


class TestDeterminismAndLimits:
    def test_root_independence_and_mapping_limits(self, tmp_path: Path) -> None:
        dir_a = tmp_path / "a"
        dir_b = tmp_path / "b"
        code = "def create_item(name: str) -> str:\n    return name\n"
        for root in (dir_a, dir_b):
            _write_file(root, "app.py", code)

        spec = _make_spec(
            "SPEC-DET",
            (
                _make_req("REQ-001", "Create item", "create item"),
                _make_req("REQ-002", "Second item", "second item"),
            ),
        )

        idx_a = build_codebase_index(dir_a)
        cg_a = build_call_graph(idx_a, dir_a)
        dfg_a = build_data_flow_graph(idx_a, cg_a, dir_a)
        ep_a = build_execution_paths(idx_a, cg_a, dfg_a, dir_a)
        rep_a = map_requirements_to_code_evidence(spec, idx_a, cg_a, dfg_a, ep_a)

        idx_b = build_codebase_index(dir_b)
        cg_b = build_call_graph(idx_b, dir_b)
        dfg_b = build_data_flow_graph(idx_b, cg_b, dir_b)
        ep_b = build_execution_paths(idx_b, cg_b, dfg_b, dir_b)
        rep_b = map_requirements_to_code_evidence(spec, idx_b, cg_b, dfg_b, ep_b)

        assert rep_a.report_sha256 == rep_b.report_sha256
        assert rep_a.to_dict() == rep_b.to_dict()

        capped = map_requirements_to_code_evidence(
            spec,
            idx_a,
            cg_a,
            dfg_a,
            ep_a,
            mapping_limits=EvidenceMappingLimits(max_requirements=1),
        )
        assert capped.truncated is True
        assert capped.is_complete is False
        assert len(capped.assessments) == 1
        assert any(d.code == "MAX_REQUIREMENTS_EXCEEDED" for d in capped.diagnostics)


class TestStudentManagementEvidenceBenchmark:
    def test_complete_vs_imperfect_delete_requirement_evidence(self) -> None:
        complete_root = REPO_ROOT / "examples" / "student_management" / "complete" / "app"
        imperfect_root = (
            REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app"
        )
        if not complete_root.is_dir() or not imperfect_root.is_dir():
            return

        spec = _make_spec(
            "SPEC-SM",
            (
                _make_req(
                    "REQ-001",
                    "Register and login",
                    "register account and log in with valid credentials to obtain bearer token",
                ),
                _make_req(
                    "REQ-002",
                    "Create student",
                    "create student with name email and age receiving 201",
                ),
                _make_req(
                    "REQ-003",
                    "Retrieve and update student",
                    "retrieve and update existing student by id receiving 200",
                ),
                _make_req(
                    "REQ-004",
                    "Delete student",
                    "delete existing student by id receiving 204",
                ),
            ),
        )

        c_idx = build_codebase_index(complete_root)
        c_cg = build_call_graph(c_idx, complete_root)
        c_dfg = build_data_flow_graph(c_idx, c_cg, complete_root)
        c_ep = build_execution_paths(c_idx, c_cg, c_dfg, complete_root)
        c_rep = map_requirements_to_code_evidence(
            spec, c_idx, c_cg, c_dfg, c_ep, mapping_limits=EvidenceMappingLimits(max_candidates_per_claim=2)
        )

        i_idx = build_codebase_index(imperfect_root)
        i_cg = build_call_graph(i_idx, imperfect_root)
        i_dfg = build_data_flow_graph(i_idx, i_cg, imperfect_root)
        i_ep = build_execution_paths(i_idx, i_cg, i_dfg, imperfect_root)
        i_rep = map_requirements_to_code_evidence(
            spec, i_idx, i_cg, i_dfg, i_ep, mapping_limits=EvidenceMappingLimits(max_candidates_per_claim=2)
        )

        c_del = c_rep.assessment_for_requirement("REQ-004")
        i_del = i_rep.assessment_for_requirement("REQ-004")
        assert c_del is not None
        assert i_del is not None
        # Both assessments are strictly advisory and never RUNTIME_CONFIRMED
        assert c_del.advisory is True
        assert i_del.advisory is True
        assert c_del.highest_static_tier != EvidenceTier.RUNTIME_CONFIRMED
        assert i_del.highest_static_tier != EvidenceTier.RUNTIME_CONFIRMED
        # Direct data-flow check on delete_student distinguishes mutation vs read-only check
        c_del_sym = next(s for s in c_idx.symbols if s.qualified_name == "InMemoryStudentStore.delete_student")
        i_del_sym = next(s for s in i_idx.symbols if s.qualified_name == "ImperfectStudentStore.delete_student")
        assert len(c_dfg.state_mutations_in_symbol(c_del_sym.symbol_id)) >= 1
        assert len(i_dfg.state_mutations_in_symbol(i_del_sym.symbol_id)) == 0
        assert len(i_dfg.state_reads_in_symbol(i_del_sym.symbol_id)) >= 1
