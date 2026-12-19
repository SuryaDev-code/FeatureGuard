"""Unit and benchmark tests for M10.4 Data-Flow and Dependency Tracing."""

from __future__ import annotations

from pathlib import Path

from featureguard.code_intel import (
    DATA_FLOW_VERSION,
    DataFlowEdgeKind,
    DataFlowGraph,
    DataFlowLimits,
    DataFlowNodeKind,
    StateEffectKind,
    build_call_graph,
    build_codebase_index,
    build_data_flow_graph,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_file(base: Path, rel: str, content: str) -> Path:
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


class TestIntraProceduralDataFlow:
    def test_assignments_unpacking_attributes_conditions_and_validations(self, tmp_path: Path) -> None:
        _write_file(
            tmp_path,
            "flow.py",
            """
class Student:
    def __init__(self, name: str, email: str) -> None:
        self.name = name
        self.email = email
        self._count = 0

    def process(self, req_email: str, items: list[str], store: dict[str, str], flag: bool) -> str:
        a = b = req_email
        x, y = a, b
        email: str = x
        self._count += 1
        assert email != ""
        if email in store:
            raise ValueError("duplicate")
        chosen = store.get(email) if flag else y
        items.append(email)
        store[email] = chosen or ""
        del store[email]
        _ = store.pop(email, None)
        _ = store[email]
        self.name = email
        return chosen or email
""",
        )

        idx = build_codebase_index(tmp_path)
        cg = build_call_graph(idx, tmp_path)
        dfg = build_data_flow_graph(idx, cg, tmp_path)

        assert isinstance(dfg, DataFlowGraph)
        assert dfg.schema_version == DATA_FLOW_VERSION
        assert dfg.index_sha256 == idx.index_sha256
        assert dfg.graph_sha256 == cg.graph_sha256
        assert dfg.is_complete is True
        assert dfg.truncated is False
        assert len(dfg.data_flow_sha256) == 64

        proc_sym = next(s for s in idx.symbols if s.qualified_name == "Student.process")
        proc_nodes = dfg.nodes_in_symbol(proc_sym.symbol_id)
        proc_edges = dfg.edges_in_symbol(proc_sym.symbol_id)

        assert any(n.kind == DataFlowNodeKind.LOCAL_VARIABLE and n.label == "a" for n in proc_nodes)
        assert any(n.kind == DataFlowNodeKind.LOCAL_VARIABLE and n.label == "b" for n in proc_nodes)
        assert any(n.kind == DataFlowNodeKind.LOCAL_VARIABLE and n.label == "x" for n in proc_nodes)
        assert any(n.kind == DataFlowNodeKind.LOCAL_VARIABLE and n.label == "y" for n in proc_nodes)
        assert any(n.kind == DataFlowNodeKind.RETURN_VALUE for n in proc_nodes)

        edge_kinds = {e.kind for e in proc_edges}
        assert DataFlowEdgeKind.ASSIGNMENT in edge_kinds
        assert DataFlowEdgeKind.VALIDATION_CHECK in edge_kinds
        assert DataFlowEdgeKind.CONDITION_DEPENDENCY in edge_kinds
        assert DataFlowEdgeKind.COLLECTION_READ in edge_kinds
        assert DataFlowEdgeKind.COLLECTION_MUTATION in edge_kinds
        assert DataFlowEdgeKind.ATTRIBUTE_WRITE in edge_kinds
        assert DataFlowEdgeKind.RETURN_PROPAGATION in edge_kinds

        mut_nodes = dfg.state_mutations_in_symbol(proc_sym.symbol_id)
        read_nodes = dfg.state_reads_in_symbol(proc_sym.symbol_id)
        assert len(mut_nodes) >= 5  # augassign, append, subscript_write, delete, pop, attr_write
        assert len(read_nodes) >= 2  # in store, store.get, store[email]


class TestInterProceduralAndFrameworkFlow:
    def test_cross_module_fastapi_pydantic_depends_and_flask(self, tmp_path: Path) -> None:
        _write_file(
            tmp_path,
            "repo.py",
            """
class Repo:
    def __init__(self) -> None:
        self._items: dict[str, str] = {}

    def save(self, key: str, value: str) -> str:
        self._items[key] = value
        return value
""",
        )
        _write_file(
            tmp_path,
            "api.py",
            """
from fastapi import Depends, FastAPI
from pydantic import BaseModel
from flask import Flask
from repo import Repo

class ItemIn(BaseModel):
    key: str
    value: str

def get_auth() -> str:
    return "tok"

def create_fastapi() -> FastAPI:
    app = FastAPI()
    repo = Repo()

    @app.post("/items")
    def add_item(payload: ItemIn, auth: str = Depends(get_auth)) -> str:
        saved = repo.save(payload.key, payload.value)
        return saved

    return app

def create_flask() -> Flask:
    app = Flask(__name__)

    @app.route("/hello/<name>")
    def hello(name: str) -> str:
        return name

    return app
""",
        )

        idx = build_codebase_index(tmp_path)
        cg = build_call_graph(idx, tmp_path)
        dfg = build_data_flow_graph(idx, cg, tmp_path)

        add_item_sym = next(
            s for s in idx.symbols if s.qualified_name == "create_fastapi.<locals>.add_item"
        )
        add_nodes = dfg.nodes_in_symbol(add_item_sym.symbol_id)
        ext_inputs = [n for n in add_nodes if n.kind == DataFlowNodeKind.EXTERNAL_INPUT]
        assert any(n.label == "request_body:ItemIn" for n in ext_inputs)
        # Depends parameter must NOT be misclassified as raw HTTP input
        assert not any("auth" in n.label for n in ext_inputs)

        # Inter-procedural edges linking add_item -> Repo.save and Repo.save return -> call result
        assert dfg.interprocedural_edge_count >= 3
        add_edges = dfg.edges_in_symbol(add_item_sym.symbol_id)
        assert any(
            e.analysis_method == "interprocedural_positional_arg" for e in add_edges
        )
        assert any(
            e.analysis_method == "interprocedural_return_value" for e in add_edges
        )

        hello_sym = next(
            s for s in idx.symbols if s.qualified_name == "create_flask.<locals>.hello"
        )
        hello_ext = [
            n for n in dfg.nodes_in_symbol(hello_sym.symbol_id) if n.kind == DataFlowNodeKind.EXTERNAL_INPUT
        ]
        assert any(n.label == "route_param:name" for n in hello_ext)


class TestDeterminismSafetyBoundsAndUnresolved:
    def test_determinism_root_independence_no_exec_and_unresolved_calls(self, tmp_path: Path) -> None:
        dir_a = tmp_path / "copy_a"
        dir_b = tmp_path / "copy_b"
        code = """
raise RuntimeError("CANDIDATE CODE MUST NEVER EXECUTE")

def caller(unknown):
    return unknown.mystery()
"""
        for root in (dir_a, dir_b):
            _write_file(root, "mod.py", code)

        idx_a = build_codebase_index(dir_a)
        cg_a = build_call_graph(idx_a, dir_a)
        dfg_a = build_data_flow_graph(idx_a, cg_a, dir_a)

        idx_b = build_codebase_index(dir_b)
        cg_b = build_call_graph(idx_b, dir_b)
        dfg_b = build_data_flow_graph(idx_b, cg_b, dir_b)

        assert dfg_a.data_flow_sha256 == dfg_b.data_flow_sha256
        assert dfg_a.to_dict() == dfg_b.to_dict()
        assert any(d.code == "UNRESOLVED_CALL_FLOW" for d in dfg_a.diagnostics)

    def test_bounds_and_malformed_source(self, tmp_path: Path) -> None:
        _write_file(tmp_path, "broken.py", "def bad(:\n    pass\n")
        _write_file(
            tmp_path,
            "ok.py",
            """
def f(a: int, b: int) -> int:
    x = a + b
    y = x + 1
    z = y + 2
    return z
""",
        )
        idx = build_codebase_index(tmp_path)
        cg = build_call_graph(idx, tmp_path)

        dfg_node_cap = build_data_flow_graph(
            idx, cg, tmp_path, flow_limits=DataFlowLimits(max_nodes=2)
        )
        assert dfg_node_cap.truncated is True
        assert dfg_node_cap.is_complete is False
        assert len(dfg_node_cap.nodes) == 2

        dfg_expr_cap = build_data_flow_graph(
            idx, cg, tmp_path, flow_limits=DataFlowLimits(max_expressions_per_function=2)
        )
        assert dfg_expr_cap.truncated is True
        assert any(d.code == "FUNCTION_EXPR_LIMIT_EXCEEDED" for d in dfg_expr_cap.diagnostics)


class TestStudentManagementBenchmark:
    def test_complete_vs_imperfect_delete_student_state_effects(self) -> None:
        complete_root = REPO_ROOT / "examples" / "student_management" / "complete" / "app"
        imperfect_root = (
            REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app"
        )
        if not complete_root.is_dir() or not imperfect_root.is_dir():
            return

        c_idx = build_codebase_index(complete_root)
        c_cg = build_call_graph(c_idx, complete_root)
        c_dfg = build_data_flow_graph(c_idx, c_cg, complete_root)

        i_idx = build_codebase_index(imperfect_root)
        i_cg = build_call_graph(i_idx, imperfect_root)
        i_dfg = build_data_flow_graph(i_idx, i_cg, imperfect_root)

        c_del = next(
            s for s in c_idx.symbols if s.qualified_name == "InMemoryStudentStore.delete_student"
        )
        i_del = next(
            s for s in i_idx.symbols if s.qualified_name == "ImperfectStudentStore.delete_student"
        )

        c_muts = c_dfg.state_mutations_in_symbol(c_del.symbol_id)
        i_muts = i_dfg.state_mutations_in_symbol(i_del.symbol_id)
        i_reads = i_dfg.state_reads_in_symbol(i_del.symbol_id)

        assert len(c_muts) >= 1  # self._students.pop(...)
        assert len(i_muts) == 0  # student_id in self._students (no mutation!)
        assert len(i_reads) >= 1  # membership check is read-only
        assert all(n.state_effect == StateEffectKind.STATE_READ for n in i_reads)
