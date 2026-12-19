"""Unit and benchmark tests for M10.3 Cross-Module Symbol Resolution and Call Graph."""

from __future__ import annotations

import time
from pathlib import Path

from featureguard.code_intel import (
    CALL_GRAPH_VERSION,
    CallGraph,
    CallGraphLimits,
    CallRelationshipKind,
    ResolutionClassification,
    build_call_graph,
    build_codebase_index,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_file(base: Path, rel: str, content: str) -> Path:
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


class TestDirectAndCrossModuleResolution:
    def test_direct_imported_aliased_relative_and_class_calls(self, tmp_path: Path) -> None:
        _write_file(tmp_path, "pkg/__init__.py", "")
        _write_file(
            tmp_path,
            "pkg/helpers.py",
            """
def format_name(raw: str) -> str:
    return raw.strip()

class Calculator:
    @staticmethod
    def add(a: int, b: int) -> int:
        return a + b

    @classmethod
    def make(cls) -> "Calculator":
        return cls.create_internal()

    @classmethod
    def create_internal(cls) -> "Calculator":
        return cls()

    def compute(self, x: int) -> int:
        return self.helper_method(x)

    def helper_method(self, x: int) -> int:
        return x * 2
""",
        )
        _write_file(
            tmp_path,
            "pkg/service.py",
            """
import pkg.helpers as hp
from .helpers import Calculator, format_name as fmt

def local_step(val: str) -> str:
    return val.upper()

def run_pipeline(name: str, calc_param: Calculator) -> int:
    cleaned = fmt(name)
    _ = local_step(cleaned)
    _ = hp.format_name(cleaned)
    _ = Calculator.add(1, 2)
    c = Calculator()
    _ = c.compute(3)
    return calc_param.compute(4)
""",
        )

        idx = build_codebase_index(tmp_path)
        cg = build_call_graph(idx, tmp_path)
        assert isinstance(cg, CallGraph)
        assert cg.graph_version == CALL_GRAPH_VERSION
        assert cg.index_sha256 == idx.index_sha256
        assert cg.is_complete is True
        assert cg.truncated is False
        assert len(cg.graph_sha256) == 64

        # Never emit CONFIRMED_OBSERVED from static AST analysis
        assert all(
            e.classification != ResolutionClassification.CONFIRMED_OBSERVED for e in cg.edges
        )

        syms = {(s.module_name, s.qualified_name): s.symbol_id for s in idx.symbols}
        run_id = syms[("pkg.service", "run_pipeline")]
        outgoing = cg.outgoing_edges(run_id)
        by_callee = {
            (e.callee_symbol_id, e.relationship_kind): e for e in outgoing if e.callee_symbol_id
        }

        assert (syms[("pkg.helpers", "format_name")], CallRelationshipKind.IMPORTED_CALL) in by_callee
        assert (syms[("pkg.service", "local_step")], CallRelationshipKind.DIRECT_CALL) in by_callee
        assert (
            syms[("pkg.helpers", "format_name")],
            CallRelationshipKind.MODULE_QUALIFIED_CALL,
        ) in by_callee
        assert (
            syms[("pkg.helpers", "Calculator.add")],
            CallRelationshipKind.CLASS_OR_STATIC_METHOD_CALL,
        ) in by_callee
        assert (syms[("pkg.helpers", "Calculator")], CallRelationshipKind.CONSTRUCTOR_CALL) in by_callee
        assert (
            syms[("pkg.helpers", "Calculator.compute")],
            CallRelationshipKind.METHOD_CALL,
        ) in by_callee

        # Check self.method() and cls.method() inside Calculator
        calc_compute_id = syms[("pkg.helpers", "Calculator.compute")]
        compute_out = cg.outgoing_edges(calc_compute_id)
        assert any(
            e.callee_symbol_id == syms[("pkg.helpers", "Calculator.helper_method")]
            and e.resolution_method == "self_method"
            for e in compute_out
        )

        calc_make_id = syms[("pkg.helpers", "Calculator.make")]
        make_out = cg.outgoing_edges(calc_make_id)
        assert any(
            e.callee_symbol_id == syms[("pkg.helpers", "Calculator.create_internal")]
            and e.resolution_method == "cls_method"
            for e in make_out
        )


class TestScopeAndAmbiguityResolution:
    def test_nested_recursive_sibling_and_conditional_defs(self, tmp_path: Path) -> None:
        _write_file(
            tmp_path,
            "scopes.py",
            """
def sibling_b(n: int) -> int:
    if n <= 0:
        return 0
    return sibling_b(n - 1)

def outer(flag: bool) -> int:
    def inner(x: int) -> int:
        return sibling_b(x)

    if flag:
        def cond_fn() -> int:
            return 1
    else:
        def cond_fn() -> int:
            return 2

    return inner(3) + cond_fn()
""",
        )

        idx = build_codebase_index(tmp_path)
        cg = build_call_graph(idx, tmp_path)
        syms = {s.qualified_name: s.symbol_id for s in idx.symbols}

        # Recursive self-call
        sib_out = cg.outgoing_edges(syms["sibling_b"])
        assert any(
            e.callee_symbol_id == syms["sibling_b"]
            and e.classification == ResolutionClassification.INFERRED_STRUCTURAL
            for e in sib_out
        )

        # Nested call outer -> inner
        outer_out = cg.outgoing_edges(syms["outer"])
        assert any(
            e.callee_symbol_id == syms["outer.<locals>.inner"]
            and e.relationship_kind == CallRelationshipKind.NESTED_CALL
            for e in outer_out
        )

        # Conditional multiple definitions -> UNRESOLVED_DYNAMIC with ambiguity explanation
        cond_edges = [e for e in outer_out if e.call_expression.startswith("cond_fn(")]
        assert len(cond_edges) == 1
        assert cond_edges[0].classification == ResolutionClassification.UNRESOLVED_DYNAMIC
        assert cond_edges[0].callee_symbol_id is None
        assert "Ambiguous" in cond_edges[0].uncertainty_reason

        # Nested inner -> sibling_b
        inner_out = cg.outgoing_edges(syms["outer.<locals>.inner"])
        assert any(e.callee_symbol_id == syms["sibling_b"] for e in inner_out)


class TestFrameworkAndDynamicBehavior:
    def test_factory_fastapi_flask_depends_and_dynamic_calls(self, tmp_path: Path) -> None:
        _write_file(
            tmp_path,
            "web.py",
            """
from fastapi import APIRouter, Depends, FastAPI
from flask import Blueprint, Flask
from wildcard_mod import *

def require_auth() -> str:
    return "ok"

def create_fastapi_app() -> FastAPI:
    app = FastAPI()
    router = APIRouter(prefix="/items")

    @router.get("/{item_id}")
    async def get_item(item_id: str, user: str = Depends(require_auth), unknown_dep=None) -> str:
        _ = getattr(unknown_dep, "run")()
        _ = globals()["dynamic_fn"]()
        _ = unknown_dep.missing_method()
        _ = maybe_from_wildcard()
        return item_id

    app.include_router(router, prefix="/api")
    return app

def create_flask_app() -> Flask:
    app = Flask(__name__)
    bp = Blueprint("bp", __name__, url_prefix="/bp")

    @bp.route("/ping")
    def ping() -> str:
        return "pong"

    app.register_blueprint(bp, url_prefix="/v1")
    return app
""",
        )

        idx = build_codebase_index(tmp_path)
        cg = build_call_graph(idx, tmp_path)
        syms = {s.qualified_name: s.symbol_id for s in idx.symbols}

        factory_id = syms["create_fastapi_app"]
        get_item_id = syms["create_fastapi_app.<locals>.get_item"]
        auth_id = syms["require_auth"]

        factory_out = cg.outgoing_edges(factory_id)
        assert any(
            e.callee_symbol_id == get_item_id
            and e.relationship_kind == CallRelationshipKind.FRAMEWORK_ROUTE_BINDING
            for e in factory_out
        )
        assert any(
            e.relationship_kind == CallRelationshipKind.ROUTER_REGISTRATION
            for e in factory_out
        )

        flask_out = cg.outgoing_edges(syms["create_flask_app"])
        assert any(
            e.callee_symbol_id == syms["create_flask_app.<locals>.ping"]
            and e.relationship_kind == CallRelationshipKind.FRAMEWORK_ROUTE_BINDING
            for e in flask_out
        )

        get_item_out = cg.outgoing_edges(get_item_id)
        assert any(
            e.callee_symbol_id == auth_id
            and e.relationship_kind == CallRelationshipKind.DEPENDENCY_INJECTION
            for e in get_item_out
        )

        # Dynamic calls remain UNRESOLVED_DYNAMIC with clear uncertainty reasons
        unresolved = [
            e
            for e in get_item_out
            if e.classification == ResolutionClassification.UNRESOLVED_DYNAMIC
        ]
        assert len(unresolved) >= 4
        assert all(e.callee_symbol_id is None and e.uncertainty_reason for e in unresolved)
        assert any("wildcard" in e.uncertainty_reason.lower() for e in unresolved)


class TestDeterminismSafetyAndBounds:
    def test_determinism_root_independence_and_no_execution(self, tmp_path: Path) -> None:
        dir_a = tmp_path / "app_one"
        dir_b = tmp_path / "app_two"
        code = """
raise RuntimeError("CANDIDATE CODE MUST NEVER BE EXECUTED")

def a() -> int:
    return b()

def b() -> int:
    return 1
"""
        for root in (dir_a, dir_b):
            _write_file(root, "danger.py", code)

        idx_a = build_codebase_index(dir_a)
        idx_b = build_codebase_index(dir_b)
        cg_a = build_call_graph(idx_a, dir_a)
        cg_b = build_call_graph(idx_b, dir_b)

        assert cg_a.graph_sha256 == cg_b.graph_sha256
        assert cg_a.to_dict() == cg_b.to_dict()

        _write_file(dir_b, "danger.py", code + "\ndef c() -> int:\n    return a()\n")
        idx_b2 = build_codebase_index(dir_b)
        cg_b2 = build_call_graph(idx_b2, dir_b)
        assert cg_b2.graph_sha256 != cg_a.graph_sha256

    def test_node_edge_and_call_site_bounds(self, tmp_path: Path) -> None:
        _write_file(
            tmp_path,
            "many.py",
            """
def f1(): pass
def f2(): pass
def caller():
    f1()
    f2()
    f1()
""",
        )
        idx = build_codebase_index(tmp_path)

        cg_node_bound = build_call_graph(idx, tmp_path, graph_limits=CallGraphLimits(max_nodes=1))
        assert cg_node_bound.truncated is True
        assert cg_node_bound.is_complete is False
        assert len(cg_node_bound.nodes) == 1
        assert any(d.code == "NODE_LIMIT_EXCEEDED" for d in cg_node_bound.diagnostics)

        cg_edge_bound = build_call_graph(idx, tmp_path, graph_limits=CallGraphLimits(max_edges=1))
        assert cg_edge_bound.truncated is True
        assert cg_edge_bound.is_complete is False
        assert len(cg_edge_bound.edges) == 1

        cg_site_bound = build_call_graph(
            idx, tmp_path, graph_limits=CallGraphLimits(max_call_sites_per_module=1)
        )
        assert cg_site_bound.truncated is True
        assert any(d.code == "CALL_SITE_LIMIT_EXCEEDED" for d in cg_site_bound.diagnostics)

    def test_synthetic_benchmark_and_student_management_example(self, tmp_path: Path) -> None:
        # 25-module synthetic project performance benchmark
        for i in range(25):
            prev = f"from mod_{i - 1} import fn_{i - 1}\n" if i > 0 else ""
            call = f"fn_{i - 1}()" if i > 0 else "1"
            _write_file(tmp_path, f"mod_{i}.py", f"{prev}\ndef fn_{i}() -> int:\n    return {call}\n")

        t0 = time.perf_counter()
        idx = build_codebase_index(tmp_path)
        cg = build_call_graph(idx, tmp_path)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert len(idx.modules) == 25
        assert len(idx.symbols) == 25
        assert cg.total_call_sites == 24
        assert cg.resolved_edge_count == 24
        assert cg.unresolved_edge_count == 0
        assert cg.truncated is False
        assert elapsed_ms < 5000.0

        # Real M9.5 Student Management Complete example
        app_root = REPO_ROOT / "examples" / "student_management" / "complete" / "app"
        if app_root.is_dir():
            ex_idx = build_codebase_index(app_root)
            ex_cg = build_call_graph(ex_idx, app_root)
            assert ex_cg.truncated is False
            assert ex_cg.resolved_edge_count > 0
            assert ex_cg.framework_edge_count > 0
            assert any(
                e.relationship_kind == CallRelationshipKind.DEPENDENCY_INJECTION
                and e.callee_symbol_id is not None
                for e in ex_cg.edges
            )
