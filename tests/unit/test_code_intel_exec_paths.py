"""Unit and benchmark tests for M10.5 Execution-Path and Control-Flow Analysis."""

from __future__ import annotations

from pathlib import Path

from featureguard.code_intel import (
    EXEC_PATHS_VERSION,
    ControlFlowNodeKind,
    EntryPointKind,
    ExecutionPathLimits,
    ExecutionPathReport,
    TerminationKind,
    build_call_graph,
    build_codebase_index,
    build_data_flow_graph,
    build_execution_paths,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_file(base: Path, rel: str, content: str) -> Path:
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


class TestControlFlowConstruction:
    def test_conditionals_loops_exceptions_with_and_early_exit(self, tmp_path: Path) -> None:
        _write_file(
            tmp_path,
            "cfg.py",
            """
class DummyCtx:
    def __enter__(self): return self
    def __exit__(self, *args): return False

def complex_fn(items: list[int], flag: bool) -> int:
    assert items is not None
    with DummyCtx():
        total = 0
        for item in items:
            if item < 0:
                continue
            if item > 100:
                break
            total += item
        try:
            if flag:
                raise ValueError("bad flag")
            elif total == 0:
                return -1
            else:
                return total
        except ValueError:
            return 0
""",
        )

        idx = build_codebase_index(tmp_path)
        cg = build_call_graph(idx, tmp_path)
        dfg = build_data_flow_graph(idx, cg, tmp_path)
        sym = next(s for s in idx.symbols if s.qualified_name == "complex_fn")
        rep = build_execution_paths(
            idx, cg, dfg, tmp_path, entry_symbol_ids=(sym.symbol_id,)
        )

        assert isinstance(rep, ExecutionPathReport)
        assert rep.schema_version == EXEC_PATHS_VERSION
        summary = rep.summary_for_symbol(sym.symbol_id)
        assert summary is not None
        assert summary.entry_kind == EntryPointKind.CALLABLE
        assert summary.early_returns >= 2
        assert "ValueError('bad flag')" in summary.raises

        node_kinds = {n.kind for n in summary.nodes}
        assert ControlFlowNodeKind.ENTRY in node_kinds
        assert ControlFlowNodeKind.EXIT in node_kinds
        assert ControlFlowNodeKind.VALIDATION in node_kinds
        assert ControlFlowNodeKind.LOOP in node_kinds
        assert ControlFlowNodeKind.CONDITION in node_kinds
        assert ControlFlowNodeKind.EXCEPTION_HANDLER in node_kinds
        assert ControlFlowNodeKind.RAISE in node_kinds
        assert ControlFlowNodeKind.RETURN in node_kinds

        terms = {p.termination for p in summary.paths}
        assert TerminationKind.EARLY_RETURN in terms or TerminationKind.EXCEPTION_RAISE in terms
        assert any(d.code == "LOOP_BOUNDED" for d in summary.diagnostics)


class TestInterproceduralAndFrameworkEntryPoints:
    def test_fastapi_flask_depends_recursion_and_unresolved_calls(self, tmp_path: Path) -> None:
        _write_file(
            tmp_path,
            "app.py",
            """
from fastapi import Depends, FastAPI
from flask import Flask

def require_user() -> str:
    return "u"

def recurse(n: int) -> int:
    if n <= 0:
        return 0
    return recurse(n - 1)

def create_api() -> FastAPI:
    app = FastAPI()

    @app.get("/check/{n}")
    def check(n: int, user: str = Depends(require_user), unknown=None) -> int:
        val = recurse(n)
        _ = unknown.dynamic()
        return val

    return app

def create_flask() -> Flask:
    app = Flask(__name__)

    @app.route("/ping")
    def ping() -> str:
        return "pong"

    return app
""",
        )

        idx = build_codebase_index(tmp_path)
        cg = build_call_graph(idx, tmp_path)
        dfg = build_data_flow_graph(idx, cg, tmp_path)
        rep = build_execution_paths(idx, cg, dfg, tmp_path)

        route_sums = rep.route_summaries()
        assert len(route_sums) == 2

        check_sym = next(s for s in idx.symbols if s.qualified_name == "create_api.<locals>.check")
        check_sum = rep.summary_for_symbol(check_sym.symbol_id)
        assert check_sum is not None
        assert check_sum.entry_kind == EntryPointKind.ROUTE_HANDLER
        assert any(n.label.startswith("depends:") for n in check_sum.nodes)
        assert any(d.code == "RECURSION_CYCLE_CUTOFF" for d in check_sum.diagnostics)
        assert any(d.code == "UNRESOLVED_CALL_IN_PATH" for d in check_sum.diagnostics)
        assert check_sum.is_complete is False


class TestDeterminismBoundsAndSafety:
    def test_determinism_root_independence_config_sensitivity_and_no_exec(self, tmp_path: Path) -> None:
        dir_a = tmp_path / "a"
        dir_b = tmp_path / "b"
        code = """
raise RuntimeError("MUST NEVER EXECUTE")

def branchy(a: bool, b: bool, c: bool) -> int:
    x = 1 if a else 2
    if a:
        x += 1
    if b:
        x += 2
    if c:
        x += 4
    return x
"""
        for root in (dir_a, dir_b):
            _write_file(root, "m.py", code)

        idx_a = build_codebase_index(dir_a)
        cg_a = build_call_graph(idx_a, dir_a)
        dfg_a = build_data_flow_graph(idx_a, cg_a, dir_a)
        sym_a = next(s for s in idx_a.symbols if s.name == "branchy")
        rep_a = build_execution_paths(idx_a, cg_a, dfg_a, dir_a, entry_symbol_ids=(sym_a.symbol_id,))

        idx_b = build_codebase_index(dir_b)
        cg_b = build_call_graph(idx_b, dir_b)
        dfg_b = build_data_flow_graph(idx_b, cg_b, dir_b)
        sym_b = next(s for s in idx_b.symbols if s.name == "branchy")
        rep_b = build_execution_paths(idx_b, cg_b, dfg_b, dir_b, entry_symbol_ids=(sym_b.symbol_id,))

        assert rep_a.report_sha256 == rep_b.report_sha256
        assert rep_a.to_dict() == rep_b.to_dict()

        # Configuration-sensitive fingerprint & path explosion bound
        rep_capped = build_execution_paths(
            idx_a,
            cg_a,
            dfg_a,
            dir_a,
            entry_symbol_ids=(sym_a.symbol_id,),
            path_limits=ExecutionPathLimits(max_paths_per_entry=2),
        )
        assert rep_capped.truncated is True
        assert rep_capped.is_complete is False
        assert rep_capped.total_paths == 2
        assert rep_capped.report_sha256 != rep_a.report_sha256
        assert any(d.code == "MAX_PATHS_PER_ENTRY_EXCEEDED" for d in rep_capped.diagnostics)


class TestStudentManagementBenchmark:
    def test_complete_vs_imperfect_delete_route_paths(self) -> None:
        complete_root = REPO_ROOT / "examples" / "student_management" / "complete" / "app"
        imperfect_root = (
            REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app"
        )
        if not complete_root.is_dir() or not imperfect_root.is_dir():
            return

        c_idx = build_codebase_index(complete_root)
        c_cg = build_call_graph(c_idx, complete_root)
        c_dfg = build_data_flow_graph(c_idx, c_cg, complete_root)
        c_rep = build_execution_paths(c_idx, c_cg, c_dfg, complete_root)

        i_idx = build_codebase_index(imperfect_root)
        i_cg = build_call_graph(i_idx, imperfect_root)
        i_dfg = build_data_flow_graph(i_idx, i_cg, imperfect_root)
        i_rep = build_execution_paths(i_idx, i_cg, i_dfg, imperfect_root)

        c_del_sym = next(
            s for s in c_idx.symbols if s.qualified_name == "create_app.<locals>.delete_student"
        )
        i_del_sym = next(
            s for s in i_idx.symbols if s.qualified_name == "create_app.<locals>.delete_student"
        )

        c_del_sum = c_rep.summary_for_symbol(c_del_sym.symbol_id)
        i_del_sum = i_rep.summary_for_symbol(i_del_sym.symbol_id)
        assert c_rep.truncated is False
        assert i_rep.truncated is False
        assert c_del_sum is not None
        assert i_del_sum is not None
        assert len(c_del_sum.state_mutations) >= 1
        assert len(i_del_sum.state_mutations) == 0
        assert len(i_del_sum.state_reads) >= 1
