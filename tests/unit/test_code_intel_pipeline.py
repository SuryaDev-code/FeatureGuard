"""Unit and integration tests for M10.7 Deep Code Intelligence Pipeline, Service, and CLI."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

from featureguard.cli.main import main as cli_main
from featureguard.code_intel import (
    DEEP_PIPELINE_VERSION,
    DeepCodeAnalysisResult,
    EvidenceCategory,
    EvidenceGapKind,
    EvidenceTier,
    ScannerLimits,
    analyze_codebase_deep,
    render_deep_analysis_markdown,
)
from featureguard.project import create_project
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.services.code_intel_service import CodeIntelService

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_file(base: Path, rel: str, content: str) -> Path:
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def _make_spec(spec_id: str, reqs: tuple[tuple[str, str, str], ...]) -> ExpectedBehaviourSpec:
    digest = hashlib.sha256(spec_id.encode("utf-8")).hexdigest()
    atoms = []
    for rid, title, action in reqs:
        sp = SourceSpan(0, len(action), 1, 1, action)
        atoms.append(
            AtomicRequirement(
                requirement_id=rid,
                title=title,
                actor=None,
                preconditions=(),
                action=ProvenancedClaim(action, ProvenanceKind.EXPLICIT, sp),
                expected_outcomes=(),
                constraints=(),
                invariants=(),
                source_span=sp,
                status=RequirementStatus.CLEAR,
            )
        )
    return ExpectedBehaviourSpec(
        spec_id=spec_id,
        original_text_sha256=digest,
        normalized_text_sha256=digest,
        requirements=tuple(atoms),
    )


class TestDeepPipeline:
    def test_determinism_fingerprints_no_exec_and_markdown(self, tmp_path: Path) -> None:
        dir_a = tmp_path / "a"
        dir_b = tmp_path / "b"
        code = """
raise RuntimeError("CANDIDATE CODE MUST NEVER EXECUTE")

def delete_widget(widget_id: str, widgets: dict[str, str]) -> bool:
    return widgets.pop(widget_id, None) is not None

def create_widget(widget_id: str, widgets: dict[str, str]) -> str:
    widgets[widget_id] = "new"
    return widget_id
"""
        for root in (dir_a, dir_b):
            _write_file(root, "widgets.py", code)

        spec = _make_spec(
            "SPEC-W",
            (("REQ-001", "Delete widget", "delete existing widget by id"),),
        )

        res_a = analyze_codebase_deep(dir_a, spec=spec)
        res_b = analyze_codebase_deep(dir_b, spec=spec)

        assert isinstance(res_a, DeepCodeAnalysisResult)
        assert res_a.pipeline_version == DEEP_PIPELINE_VERSION
        assert res_a.pipeline_sha256 == res_b.pipeline_sha256
        assert res_a.upstream_fingerprints == res_b.upstream_fingerprints
        assert res_a.upstream_fingerprints["index_sha256"] == res_a.codebase_index.index_sha256
        assert res_a.upstream_fingerprints["graph_sha256"] == res_a.call_graph.graph_sha256
        assert res_a.upstream_fingerprints["data_flow_sha256"] == res_a.data_flow.data_flow_sha256
        assert res_a.upstream_fingerprints["exec_paths_sha256"] == res_a.exec_paths.report_sha256
        assert res_a.evidence_mapping is not None
        assert (
            res_a.upstream_fingerprints["evidence_mapping_sha256"]
            == res_a.evidence_mapping.report_sha256
        )

        # Action-verb filtering ensures delete_widget is matched and create_widget is excluded
        del_assess = res_a.evidence_mapping.assessment_for_requirement("REQ-001")
        assert del_assess is not None
        assert del_assess.highest_static_tier != EvidenceTier.RUNTIME_CONFIRMED
        sym_ids = del_assess.relevant_symbol_ids
        assert any("delete_widget" in sid for sid in sym_ids)
        assert not any("create_widget" in sid for sid in sym_ids)

        md = render_deep_analysis_markdown(res_a)
        assert "strictly advisory" in md
        assert "REQ-001: Delete widget" in md

    def test_truncation_propagates(self, tmp_path: Path) -> None:
        _write_file(tmp_path, "m1.py", "def f1(): return 1\n")
        _write_file(tmp_path, "m2.py", "def f2(): return 2\n")

        res = analyze_codebase_deep(tmp_path, limits=ScannerLimits(max_files=1))
        assert res.truncated is True
        assert res.is_complete is False
        assert any("truncated" in d.lower() for d in res.diagnostics)


class TestActionVerbPrecisionOnStudentManagement:
    def test_delete_requirement_excludes_create_and_update_crud_siblings(self) -> None:
        complete_root = REPO_ROOT / "examples" / "student_management" / "complete" / "app"
        imperfect_root = (
            REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app"
        )
        if not complete_root.is_dir() or not imperfect_root.is_dir():
            return

        spec = _make_spec(
            "SPEC-SM",
            (("REQ-004", "Delete student", "delete existing student by id receiving 204"),),
        )
        c_res = analyze_codebase_deep(complete_root, spec=spec)
        i_res = analyze_codebase_deep(imperfect_root, spec=spec)

        assert c_res.evidence_mapping is not None
        assert i_res.evidence_mapping is not None
        c_del = c_res.evidence_mapping.assessment_for_requirement("REQ-004")
        i_del = i_res.evidence_mapping.assessment_for_requirement("REQ-004")
        assert c_del is not None and i_del is not None

        # Action-verb filtering cleanly distinguishes complete mutation vs imperfect read-only!
        assert any(e.category == EvidenceCategory.STATE_MUTATION for e in c_del.evidence_items)
        assert not any(e.category == EvidenceCategory.STATE_MUTATION for e in i_del.evidence_items)
        assert any(g.kind == EvidenceGapKind.MISSING_STATE_MUTATION for g in i_del.gaps)


class TestServiceAndCLIIntegration:
    def test_service_deep_and_exports_and_cli_analyze(self, tmp_path: Path) -> None:
        src_dir = tmp_path / "app"
        _write_file(src_dir, "main.py", "def greet(name: str) -> str:\n    return name\n")
        proj_dir = tmp_path / "proj"
        create_project(proj_dir, "DeepCLIDemo")

        svc = CodeIntelService()
        deep = svc.analyze_source_deep(src_dir, project_root=proj_dir, save_as="deep_scan_01")
        assert deep.pipeline_version == DEEP_PIPELINE_VERSION

        json_out = tmp_path / "deep.json"
        md_out = tmp_path / "deep.md"
        svc.export_deep_analysis_json(deep, json_out)
        svc.export_deep_analysis_markdown(deep, md_out)
        assert json.loads(json_out.read_text(encoding="utf-8"))["advisory"] is True
        assert "Deep Code Intelligence Report" in md_out.read_text(encoding="utf-8")

        # CLI --deep --json
        stdout = io.StringIO()
        rc = cli_main(
            ["--json", "code", "analyze", "--source", str(src_dir), "--deep"],
            stdout=stdout,
        )
        assert rc == 0
        payload = json.loads(stdout.getvalue())
        assert payload["mode"] == "deep"
        assert payload["advisory"] is True
        assert payload["pipeline_sha256"] == deep.pipeline_sha256

        # CLI shallow default
        stdout_shallow = io.StringIO()
        rc_shallow = cli_main(
            ["--json", "code", "analyze", "--source", str(src_dir)],
            stdout=stdout_shallow,
        )
        assert rc_shallow == 0
        assert json.loads(stdout_shallow.getvalue())["mode"] == "shallow"
