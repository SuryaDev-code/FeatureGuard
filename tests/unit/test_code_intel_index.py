"""Unit and benchmark tests for M10.2 Deterministic Codebase Indexing."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from featureguard.code_intel import (
    INDEX_VERSION,
    CodebaseIndex,
    CodeScanError,
    FieldRequiredness,
    FrameworkKind,
    IndexLimits,
    ScanIssueSeverity,
    ScannerLimits,
    SymbolKind,
    build_codebase_index,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_file(base: Path, rel: str, content: str) -> Path:
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


class TestCodebaseIndexCore:
    def test_packages_recursive_scopes_parameters_and_imports(self, tmp_path: Path) -> None:
        _write_file(tmp_path, "pkg/__init__.py", "from .sub import helper\n")
        _write_file(
            tmp_path,
            "pkg/sub/__init__.py",
            "from .core import helper, Service\n",
        )
        _write_file(
            tmp_path,
            "pkg/sub/core.py",
            '''
from __future__ import annotations
import json as j
from .. import sub as sub_pkg
from .missing import *
from ....outside import bad

def helper(a: int, /, b: str = "x", *args: float, flag: bool = True, **kwargs: object) -> dict[str, int]:
    """Top-level helper docstring."""
    import os

    def inner(x: int) -> int:
        return x + a

    if flag:
        def branch_fn() -> None:
            pass

    return {"a": inner(1)}

class Service:
    """Service class."""

    @classmethod
    def create(cls) -> "Service":
        return cls()

    @staticmethod
    def ping() -> str:
        return "pong"

    @property
    def label(self) -> str:
        return "svc"

    async def fetch(self, item_id: int) -> str:
        return str(item_id)
''',
        )

        idx = build_codebase_index(tmp_path)
        assert isinstance(idx, CodebaseIndex)
        assert idx.index_version == INDEX_VERSION
        assert idx.truncated is False
        assert idx.snapshot_consistent is True
        assert len(idx.index_sha256) == 64

        mod_pkg = idx.get_module("pkg")
        assert mod_pkg is not None
        assert mod_pkg.is_package is True
        assert mod_pkg.parse_status == "PARSED"

        core_mod = idx.get_module("pkg.sub.core")
        assert core_mod is not None
        assert core_mod.package_name == "pkg.sub"

        core_syms = {s.qualified_name: s for s in idx.symbols_in_module("pkg.sub.core")}
        assert "helper" in core_syms
        assert "helper.<locals>.inner" in core_syms
        assert "helper.<locals>.branch_fn" in core_syms
        assert "Service" in core_syms
        assert "Service.create" in core_syms
        assert "Service.ping" in core_syms
        assert "Service.label" in core_syms
        assert "Service.fetch" in core_syms

        helper_sym = core_syms["helper"]
        assert helper_sym.kind == SymbolKind.FUNCTION
        assert helper_sym.scope_depth == 0
        assert helper_sym.is_nested is False
        assert helper_sym.return_annotation == "dict[(str, int)]"
        assert helper_sym.docstring == "Top-level helper docstring."
        assert [p.kind for p in helper_sym.parameters] == [
            "POSITIONAL_ONLY",
            "POSITIONAL_OR_KEYWORD",
            "VAR_POSITIONAL",
            "KEYWORD_ONLY",
            "VAR_KEYWORD",
        ]
        assert helper_sym.parameters[1].has_default is True
        assert helper_sym.parameters[1].default_repr == "'x'"

        inner_sym = core_syms["helper.<locals>.inner"]
        assert inner_sym.parent_symbol_id == helper_sym.symbol_id
        assert inner_sym.scope_depth == 1
        assert inner_sym.is_nested is True
        assert idx.get_symbol(inner_sym.symbol_id) == inner_sym

        assert core_syms["Service.create"].is_classmethod is True
        assert core_syms["Service.ping"].is_staticmethod is True
        assert core_syms["Service.label"].is_property is True
        assert core_syms["Service.fetch"].kind == SymbolKind.ASYNC_METHOD

        core_imports = [i for i in idx.imports if i.module_name == "pkg.sub.core"]
        os_imp = next(i for i in core_imports if i.raw_module == "os")
        assert os_imp.scope_symbol_id == helper_sym.symbol_id
        assert os_imp.resolution_status == "EXTERNAL"

        rel_sub_imp = next(i for i in core_imports if i.alias == "sub_pkg")
        assert rel_sub_imp.is_relative is True
        assert rel_sub_imp.resolved_module == "pkg.sub"
        assert rel_sub_imp.resolution_status == "INTERNAL_MODULE"

        wildcard_imp = next(i for i in core_imports if i.imported_name == "*")
        assert wildcard_imp.resolution_status == "WILDCARD"

        bad_rel_imp = next(i for i in core_imports if i.imported_name == "bad")
        assert bad_rel_imp.resolution_status == "UNRESOLVED_RELATIVE"

        diag_codes = {d.code for d in idx.diagnostics}
        assert "WILDCARD_IMPORT" in diag_codes
        assert "UNRESOLVED_RELATIVE_IMPORT" in diag_codes


class TestFrameworkAndSchemaIndexing:
    def test_factory_scoped_fastapi_depends_and_pydantic_constraints(self, tmp_path: Path) -> None:
        _write_file(
            tmp_path,
            "app.py",
            '''
from typing import Annotated
from fastapi import APIRouter, Depends, FastAPI
from pydantic import BaseModel, Field

class ItemCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=64)
    qty: int = Field(default=1, ge=1)

def get_db() -> str:
    return "db"

def require_user() -> str:
    return "user"

def create_app() -> FastAPI:
    app = FastAPI()
    router = APIRouter(prefix="/items")

    @router.post("/{item_id}", response_model=ItemCreate, status_code=201)
    async def create_item(
        item_id: int,
        payload: ItemCreate,
        db: str = Depends(get_db),
        user: Annotated[str, Depends(require_user)] = "anon",
    ) -> ItemCreate:
        return payload

    app.include_router(router, prefix="/api/v1")
    return app
''',
        )

        idx = build_codebase_index(tmp_path)
        assert len(idx.routes) == 1
        rt = idx.routes[0]
        assert rt.framework == FrameworkKind.FASTAPI
        assert rt.http_method == "POST"
        assert rt.path == "/api/v1/items/{item_id}"
        assert rt.raw_path == "/{item_id}"
        assert rt.prefix == "/api/v1/items"
        assert rt.is_async is True
        assert rt.response_model == "ItemCreate"
        assert rt.status_code == "201"
        assert rt.handler_qualified_name == "create_app.<locals>.create_item"
        assert len(rt.dependency_injection_ids) == 2

        create_app_sym = next(s for s in idx.symbols if s.qualified_name == "create_app")
        assert rt.scope_symbol_id == create_app_sym.symbol_id
        assert idx.routes_for_handler(rt.handler_symbol_id) == (rt,)

        di_targets = {d.parameter_name: d.dependency_target for d in idx.dependency_injections}
        assert di_targets == {"db": "get_db", "user": "require_user"}

        assert len(idx.router_registrations) == 1
        reg = idx.router_registrations[0]
        assert reg.parent_receiver == "app"
        assert reg.child_receiver == "router"
        assert reg.prefix == "/api/v1"

        assert len(idx.schemas) == 1
        schema = idx.schemas[0]
        assert schema.name == "ItemCreate"
        assert schema.schema_kind == "PYDANTIC_BASE_MODEL"
        name_field = schema.fields[0]
        assert name_field.requiredness == FieldRequiredness.REQUIRED
        assert "min_length=2" in name_field.constraints
        assert "max_length=64" in name_field.constraints
        qty_field = schema.fields[1]
        assert qty_field.requiredness == FieldRequiredness.OPTIONAL
        assert "ge=1" in qty_field.constraints

    def test_flask_factory_blueprint_and_dynamic_prefix_diagnostic(self, tmp_path: Path) -> None:
        _write_file(
            tmp_path,
            "flask_app.py",
            '''
from flask import Blueprint, Flask

def create_flask_app(prefix_var: str) -> Flask:
    app = Flask(__name__)
    bp = Blueprint("users", __name__, url_prefix="/users")

    @bp.route("/profile", methods=["GET", "POST"])
    def profile() -> str:
        return "ok"

    app.register_blueprint(bp, url_prefix="/v2")

    dyn_bp = Blueprint("dyn", __name__, url_prefix=prefix_var)
    app.register_blueprint(dyn_bp, url_prefix=prefix_var)
    return app
''',
        )

        idx = build_codebase_index(tmp_path)
        assert [(r.http_method, r.path) for r in idx.routes] == [
            ("GET", "/v2/users/profile"),
            ("POST", "/v2/users/profile"),
        ]
        assert all(r.framework == FrameworkKind.FLASK for r in idx.routes)
        dyn_diags = [d for d in idx.diagnostics if d.code == "DYNAMIC_ROUTE_PREFIX"]
        assert len(dyn_diags) == 2


class TestDeterminismAndSafety:
    def test_deterministic_index_sha256_across_locations(self, tmp_path: Path) -> None:
        dir_a = tmp_path / "copy_a"
        dir_b = tmp_path / "copy_b"
        for root in (dir_a, dir_b):
            _write_file(root, "mod.py", "def f(x: int) -> int:\n    return x + 1\n")

        idx_a = build_codebase_index(dir_a)
        idx_b = build_codebase_index(dir_b)
        assert idx_a.index_sha256 == idx_b.index_sha256
        assert {k: v for k, v in idx_a.to_dict().items() if k != "root_label"} == {
            k: v for k, v in idx_b.to_dict().items() if k != "root_label"
        }

        _write_file(dir_b, "mod.py", "def f(x: int) -> int:\n    return x + 2\n")
        idx_b_modified = build_codebase_index(dir_b)
        assert idx_b_modified.index_sha256 != idx_a.index_sha256

    def test_malformed_syntax_and_resource_bounds(self, tmp_path: Path) -> None:
        _write_file(tmp_path, "broken.py", "def oops(:\n    pass\n")
        _write_file(
            tmp_path,
            "deep.py",
            "def a():\n    def b():\n        def c():\n            return 1\n",
        )

        idx = build_codebase_index(
            tmp_path,
            index_limits=IndexLimits(max_scope_depth=1),
        )
        broken_mod = idx.get_module("broken")
        assert broken_mod is not None
        assert broken_mod.parse_status == "SYNTAX_ERROR"
        assert any(
            d.code == "SYNTAX_ERROR" and d.severity == ScanIssueSeverity.ERROR
            for d in idx.diagnostics
        )
        assert any(d.code == "SCOPE_DEPTH_EXCEEDED" for d in idx.diagnostics)

        # AST node bound enforcement
        bounded_idx = build_codebase_index(
            tmp_path,
            limits=ScannerLimits(max_ast_nodes=3),
        )
        assert bounded_idx.truncated is True
        assert any(d.code == "AST_LIMIT_EXCEEDED" for d in bounded_idx.diagnostics)

        # Symbol budget enforcement
        sym_bounded = build_codebase_index(
            tmp_path,
            index_limits=IndexLimits(max_symbols=1),
        )
        assert sym_bounded.truncated is True
        assert len(sym_bounded.symbols) == 1

    def test_invalid_root_and_symlink_rejection(self, tmp_path: Path) -> None:
        with pytest.raises(CodeScanError):
            build_codebase_index(tmp_path / "does_not_exist")

        outside = tmp_path / "outside.py"
        outside.write_text("SECRET = 1\n", encoding="utf-8")
        proj = tmp_path / "proj"
        proj.mkdir()
        _write_file(proj, "ok.py", "X = 1\n")
        link_path = proj / "escape.py"
        try:
            os.symlink(outside, link_path)
        except OSError:
            pytest.skip("Symlink creation requires elevated privileges on this host.")

        idx = build_codebase_index(proj)
        assert [m.relative_path for m in idx.modules] == ["ok.py"]
        assert any(
            d.code == "SYMLINK_SKIPPED"
            and d.severity == ScanIssueSeverity.SKIPPED
            and d.relative_path == "escape.py"
            for d in idx.diagnostics
        )


class TestStudentManagementExampleBenchmark:
    def test_index_student_management_complete_example(self) -> None:
        app_root = REPO_ROOT / "examples" / "student_management" / "complete" / "app"
        if not app_root.is_dir():
            pytest.skip("Student management example directory not present.")

        idx = build_codebase_index(app_root)
        assert idx.truncated is False
        assert idx.snapshot_consistent is True
        assert len(idx.modules) >= 1
        assert len(idx.routes) >= 4
        assert any(r.handler_qualified_name.startswith("create_app.<locals>.") for r in idx.routes)
        assert any(s.schema_kind == "PYDANTIC_BASE_MODEL" for s in idx.schemas)
