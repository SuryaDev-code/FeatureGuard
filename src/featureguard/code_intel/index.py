"""Deterministic, bounded AST codebase indexer for FeatureGuard (M10.2).

Builds a structured, immutable, machine-independent ``CodebaseIndex`` over a
Python project directory without importing or executing candidate code.
"""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import asdict, dataclass, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from featureguard.code_intel.ast_extractor import (
    format_ast_expr,
    make_code_location,
    module_name_for_path,
)
from featureguard.code_intel.config import IndexLimits, ScannerLimits
from featureguard.code_intel.models import (
    CodeLocation,
    EvidenceOrigin,
    FieldRequiredness,
    FrameworkKind,
    ScanIssue,
    ScanIssueSeverity,
    SymbolKind,
)
from featureguard.code_intel.scanner import ScannedFile, ScanResult, scan_project

INDEX_VERSION = "1.0"

_FASTAPI_METHOD_DECORATORS = frozenset(
    {"get", "post", "put", "patch", "delete", "options", "head"}
)
_FLASK_METHOD_DECORATORS = frozenset({"get", "post", "put", "patch", "delete"})
_ROUTE_LIKE_DECORATORS = _FASTAPI_METHOD_DECORATORS | frozenset({"route", "api_route"})
_FIELD_CONSTRAINT_KEYS = frozenset(
    {
        "min_length",
        "max_length",
        "gt",
        "ge",
        "lt",
        "le",
        "pattern",
        "regex",
        "multiple_of",
        "min_items",
        "max_items",
        "strict",
        "frozen",
    }
)


@dataclass(frozen=True)
class IndexedParameter:
    """Typed parameter signature extracted from a function or method."""

    name: str
    kind: str
    annotation: str = ""
    has_default: bool = False
    default_repr: str = ""


@dataclass(frozen=True)
class IndexedSymbol:
    """Deterministic symbol entry with full lexical scope linkage."""

    symbol_id: str
    module_name: str
    name: str
    qualified_name: str
    kind: SymbolKind
    parent_symbol_id: str | None
    scope_depth: int
    is_nested: bool
    decorators: tuple[str, ...]
    bases: tuple[str, ...]
    parameters: tuple[IndexedParameter, ...]
    return_annotation: str
    docstring: str
    location: CodeLocation
    is_classmethod: bool = False
    is_staticmethod: bool = False
    is_property: bool = False
    origin: EvidenceOrigin = EvidenceOrigin.OBSERVED_FACT


@dataclass(frozen=True)
class IndexedImport:
    """Structured import and alias entry at module or local lexical scope."""

    import_id: str
    module_name: str
    scope_symbol_id: str | None
    raw_module: str
    imported_name: str
    alias: str
    is_from_import: bool
    is_relative: bool
    relative_level: int
    resolved_module: str | None
    resolution_status: str
    location: CodeLocation


@dataclass(frozen=True)
class IndexedDependencyInjection:
    """FastAPI ``Depends(...)`` declaration linked to a handler symbol."""

    di_id: str
    module_name: str
    handler_symbol_id: str
    parameter_name: str
    dependency_target: str
    location: CodeLocation


@dataclass(frozen=True)
class IndexedRouterRegistration:
    """Router or blueprint mount registration (``include_router`` / ``register_blueprint``)."""

    registration_id: str
    module_name: str
    scope_symbol_id: str | None
    framework: FrameworkKind
    parent_receiver: str
    child_receiver: str
    prefix: str
    is_dynamic_prefix: bool
    location: CodeLocation


@dataclass(frozen=True)
class IndexedRoute:
    """Module-level or factory-scoped HTTP route declaration."""

    route_id: str
    framework: FrameworkKind
    http_method: str
    path: str
    raw_path: str
    prefix: str
    handler_symbol_id: str
    handler_name: str
    handler_qualified_name: str
    module_name: str
    scope_symbol_id: str | None
    receiver_name: str
    is_async: bool
    dependency_injection_ids: tuple[str, ...]
    response_model: str
    status_code: str
    location: CodeLocation


@dataclass(frozen=True)
class IndexedField:
    """Field definition and constraints extracted from a schema class."""

    name: str
    type_annotation: str
    requiredness: FieldRequiredness
    default_repr: str
    constraints: tuple[str, ...]
    location: CodeLocation


@dataclass(frozen=True)
class IndexedSchema:
    """Pydantic, dataclass, or TypedDict schema definition."""

    schema_id: str
    symbol_id: str
    module_name: str
    name: str
    qualified_name: str
    schema_kind: str
    bases: tuple[str, ...]
    fields: tuple[IndexedField, ...]
    location: CodeLocation


@dataclass(frozen=True)
class IndexedModule:
    """Module-level index entry linking to contained entities."""

    module_name: str
    relative_path: str
    file_sha256: str
    is_package: bool
    package_name: str
    line_count: int
    ast_node_count: int
    symbol_ids: tuple[str, ...]
    import_ids: tuple[str, ...]
    route_ids: tuple[str, ...]
    schema_ids: tuple[str, ...]
    dependency_injection_ids: tuple[str, ...]
    parse_status: str


@dataclass(frozen=True)
class IndexDiagnostic:
    """Structured diagnostic produced during scanning or indexing."""

    diagnostic_id: str
    severity: ScanIssueSeverity
    code: str
    message: str
    relative_path: str
    line: int | None = None


@dataclass(frozen=True)
class CodebaseIndex:
    """Complete deterministic, bounded index of a Python codebase (M10.2)."""

    index_version: str
    root_label: str
    modules: tuple[IndexedModule, ...]
    symbols: tuple[IndexedSymbol, ...]
    imports: tuple[IndexedImport, ...]
    routes: tuple[IndexedRoute, ...]
    router_registrations: tuple[IndexedRouterRegistration, ...]
    schemas: tuple[IndexedSchema, ...]
    dependency_injections: tuple[IndexedDependencyInjection, ...]
    diagnostics: tuple[IndexDiagnostic, ...]
    truncated: bool
    snapshot_consistent: bool
    index_sha256: str

    def get_module(self, module_name: str) -> IndexedModule | None:
        """Return the ``IndexedModule`` matching ``module_name``, if present."""
        for mod in self.modules:
            if mod.module_name == module_name:
                return mod
        return None

    def get_symbol(self, symbol_id: str) -> IndexedSymbol | None:
        """Return the ``IndexedSymbol`` matching ``symbol_id``, if present."""
        for sym in self.symbols:
            if sym.symbol_id == symbol_id:
                return sym
        return None

    def symbols_in_module(self, module_name: str) -> tuple[IndexedSymbol, ...]:
        """Return all symbols belonging to ``module_name`` in deterministic order."""
        return tuple(sym for sym in self.symbols if sym.module_name == module_name)

    def routes_for_handler(self, symbol_id: str) -> tuple[IndexedRoute, ...]:
        """Return all routes bound to ``symbol_id``."""
        return tuple(rt for rt in self.routes if rt.handler_symbol_id == symbol_id)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this index."""
        return _to_json_compatible(self)


@dataclass(frozen=True)
class _ReceiverBinding:
    var_name: str
    framework: FrameworkKind
    kind: str  # "app" | "router" | "blueprint"
    prefix: str
    is_dynamic_prefix: bool
    scope_symbol_id: str | None


@dataclass
class _ModuleFrameworkImports:
    fastapi_app_ctors: set[str]
    fastapi_router_ctors: set[str]
    fastapi_aliases: set[str]
    fastapi_depends_names: set[str]
    flask_app_ctors: set[str]
    flask_bp_ctors: set[str]
    flask_aliases: set[str]
    pydantic_base_models: set[str]
    pydantic_field_names: set[str]
    dataclass_decorators: set[str]
    typed_dict_names: set[str]


def _to_json_compatible(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj) and not isinstance(obj, type):
        return {k: _to_json_compatible(v) for k, v in asdict(obj).items()}
    if isinstance(obj, (list, tuple)):
        return [_to_json_compatible(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): _to_json_compatible(v) for k, v in obj.items()}
    return obj


def _compute_index_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _count_ast_bounds(tree: ast.AST, max_nodes: int, max_depth: int) -> tuple[bool, int]:
    """Iteratively check AST node count and depth without hitting recursion limits."""
    stack: list[tuple[ast.AST, int]] = [(tree, 1)]
    node_count = 0
    while stack:
        node, depth = stack.pop()
        node_count += 1
        if node_count > max_nodes or depth > max_depth:
            return False, node_count
        for child in ast.iter_child_nodes(node):
            stack.append((child, depth + 1))
    return True, node_count


def _bound_text(text: str, max_chars: int) -> str:
    cleaned = text.strip()
    if len(cleaned) <= max_chars:
        return cleaned
    if max_chars <= 3:
        return cleaned[:max_chars]
    return f"{cleaned[: max_chars - 3]}..."


def _extract_docstring(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef, max_chars: int) -> str:
    doc = ast.get_docstring(node, clean=True)
    if not doc:
        return ""
    return _bound_text(doc, max_chars)


def _join_route_paths(prefix: str, raw_path: str) -> str:
    clean_prefix = prefix.strip()
    clean_raw = raw_path.strip()
    if not clean_prefix:
        if not clean_raw:
            return "/"
        return clean_raw if clean_raw.startswith("/") else f"/{clean_raw}"
    if not clean_prefix.startswith("/"):
        clean_prefix = f"/{clean_prefix}"
    clean_prefix = clean_prefix.rstrip("/")
    if not clean_raw or clean_raw == "/":
        return clean_prefix or "/"
    if not clean_raw.startswith("/"):
        clean_raw = f"/{clean_raw}"
    return f"{clean_prefix}{clean_raw}"


def _resolve_relative_module(
    current_module: str,
    is_package: bool,
    raw_module: str | None,
    level: int,
) -> tuple[str | None, bool]:
    """Resolve a relative import against ``current_module``.

    Returns ``(resolved_module, ok)``.
    """
    if level <= 0:
        return raw_module or "", True

    if current_module == "__init__":
        pkg_parts: list[str] = []
    elif is_package:
        pkg_parts = current_module.split(".")
    else:
        pkg_parts = current_module.split(".")[:-1]

    up = level - 1
    if up > len(pkg_parts):
        return None, False

    base_parts = pkg_parts[: len(pkg_parts) - up]
    if raw_module:
        base_parts.extend(part for part in raw_module.split(".") if part)
    return ".".join(base_parts), True


def _dotted_expr(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        owner = _dotted_expr(node.value)
        if owner is None:
            return None
        return f"{owner}.{node.attr}"
    return None


def _string_literal(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _keyword_arg(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _extract_str_list(node: ast.AST | None) -> list[str] | None:
    if node is None:
        return None
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        methods: list[str] = []
        for elt in node.elts:
            val = _string_literal(elt)
            if val is None or not val.strip():
                return None
            methods.append(val.strip().upper())
        return methods
    single = _string_literal(node)
    if single is not None and single.strip():
        return [single.strip().upper()]
    return None


def _extract_parameters(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    max_format_chars: int,
) -> tuple[IndexedParameter, ...]:
    args = fn.args
    params: list[IndexedParameter] = []

    pos_all = list(args.posonlyargs) + list(args.args)
    num_pos_defaults = len(args.defaults)
    first_default_idx = len(pos_all) - num_pos_defaults

    for idx, arg in enumerate(args.posonlyargs):
        has_def = idx >= first_default_idx
        def_node = args.defaults[idx - first_default_idx] if has_def else None
        params.append(
            IndexedParameter(
                name=arg.arg,
                kind="POSITIONAL_ONLY",
                annotation=format_ast_expr(arg.annotation, max_chars=max_format_chars),
                has_default=has_def,
                default_repr=format_ast_expr(def_node, max_chars=max_format_chars) if has_def else "",
            )
        )

    offset = len(args.posonlyargs)
    for idx, arg in enumerate(args.args):
        abs_idx = offset + idx
        has_def = abs_idx >= first_default_idx
        def_node = args.defaults[abs_idx - first_default_idx] if has_def else None
        params.append(
            IndexedParameter(
                name=arg.arg,
                kind="POSITIONAL_OR_KEYWORD",
                annotation=format_ast_expr(arg.annotation, max_chars=max_format_chars),
                has_default=has_def,
                default_repr=format_ast_expr(def_node, max_chars=max_format_chars) if has_def else "",
            )
        )

    if args.vararg is not None:
        params.append(
            IndexedParameter(
                name=args.vararg.arg,
                kind="VAR_POSITIONAL",
                annotation=format_ast_expr(args.vararg.annotation, max_chars=max_format_chars),
            )
        )

    for idx, arg in enumerate(args.kwonlyargs):
        def_node = args.kw_defaults[idx] if idx < len(args.kw_defaults) else None
        has_def = def_node is not None
        params.append(
            IndexedParameter(
                name=arg.arg,
                kind="KEYWORD_ONLY",
                annotation=format_ast_expr(arg.annotation, max_chars=max_format_chars),
                has_default=has_def,
                default_repr=format_ast_expr(def_node, max_chars=max_format_chars) if has_def else "",
            )
        )

    if args.kwarg is not None:
        params.append(
            IndexedParameter(
                name=args.kwarg.arg,
                kind="VAR_KEYWORD",
                annotation=format_ast_expr(args.kwarg.annotation, max_chars=max_format_chars),
            )
        )

    return tuple(params)


class _ModuleIndexer:
    """Single-module AST indexer maintaining lexical scopes and framework bindings."""

    def __init__(
        self,
        *,
        scanned: ScannedFile,
        module_name: str,
        is_package: bool,
        tree: ast.Module,
        ast_node_count: int,
        known_modules: frozenset[str],
        scanner_limits: ScannerLimits,
        index_limits: IndexLimits,
        symbol_budget_remaining: int,
        route_budget_remaining: int,
        diagnostic_budget_remaining: int,
    ) -> None:
        self.scanned = scanned
        self.module_name = module_name
        self.is_package = is_package
        self.tree = tree
        self.ast_node_count = ast_node_count
        self.source_lines = scanned.source_text.splitlines(keepends=True)
        self.known_modules = known_modules
        self.scanner_limits = scanner_limits
        self.index_limits = index_limits

        self.symbol_budget_remaining = symbol_budget_remaining
        self.route_budget_remaining = route_budget_remaining
        self.diagnostic_budget_remaining = diagnostic_budget_remaining
        self.truncated = False

        self.fw = _ModuleFrameworkImports(
            fastapi_app_ctors=set(),
            fastapi_router_ctors=set(),
            fastapi_aliases=set(),
            fastapi_depends_names=set(),
            flask_app_ctors=set(),
            flask_bp_ctors=set(),
            flask_aliases=set(),
            pydantic_base_models=set(),
            pydantic_field_names=set(),
            dataclass_decorators=set(),
            typed_dict_names=set(),
        )

        self.symbols: list[IndexedSymbol] = []
        self.imports: list[IndexedImport] = []
        self.routes: list[IndexedRoute] = []
        self.router_registrations: list[IndexedRouterRegistration] = []
        self.schemas: list[IndexedSchema] = []
        self.dependency_injections: list[IndexedDependencyInjection] = []
        self.diagnostics: list[IndexDiagnostic] = []

        # Track receiver bindings per scope stack (list of dicts from inner to outer)
        self._receiver_scopes: list[dict[str, _ReceiverBinding]] = [{}]
        # Prefix additions from include_router / register_blueprint per receiver var
        self._mounted_prefixes: list[dict[str, tuple[str, bool]]] = [{}]

    def _loc(self, node: ast.AST) -> CodeLocation:
        return make_code_location(
            self.scanned.file_record,
            self.source_lines,
            node,
            max_excerpt_chars=self.scanner_limits.max_excerpt_chars,
        )

    def _add_diagnostic(
        self,
        *,
        severity: ScanIssueSeverity,
        code: str,
        message: str,
        line: int | None = None,
    ) -> None:
        if self.diagnostic_budget_remaining <= 0:
            self.truncated = True
            return
        self.diagnostic_budget_remaining -= 1
        diag_id = f"diag:{self.scanned.file_record.relative_path}:{code}:{line or 0}:{len(self.diagnostics)}"
        self.diagnostics.append(
            IndexDiagnostic(
                diagnostic_id=diag_id,
                severity=severity,
                code=code,
                message=message,
                relative_path=self.scanned.file_record.relative_path,
                line=line,
            )
        )

    def index(self) -> None:
        # Pre-pass to collect framework/schema import names across the module
        self._collect_framework_imports(self.tree.body)
        self._prescan_receivers_and_mounts(self.tree.body)
        self._walk_block(
            self.tree.body,
            parent_symbol_id=None,
            qual_prefix=(),
            in_class=False,
            scope_depth=0,
        )

    def _prescan_receivers_and_mounts(self, stmts: list[ast.stmt]) -> None:
        """Pre-populate receiver bindings and mount prefixes in the current lexical scope."""
        for stmt in stmts:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                self._handle_receiver_assignment(stmt, scope_symbol_id=None, emit_diagnostics=False)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                self._handle_router_registration_call(
                    stmt.value,
                    scope_symbol_id=None,
                    record_registration=False,
                )
            elif isinstance(stmt, ast.If):
                self._prescan_receivers_and_mounts(stmt.body)
                self._prescan_receivers_and_mounts(stmt.orelse)
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                self._prescan_receivers_and_mounts(stmt.body)
                self._prescan_receivers_and_mounts(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                self._prescan_receivers_and_mounts(stmt.body)
            elif isinstance(stmt, ast.Try):
                self._prescan_receivers_and_mounts(stmt.body)
                self._prescan_receivers_and_mounts(stmt.orelse)
                self._prescan_receivers_and_mounts(stmt.finalbody)
                for handler in stmt.handlers:
                    self._prescan_receivers_and_mounts(handler.body)
            elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    self._prescan_receivers_and_mounts(case.body)

    def _collect_framework_imports(self, stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    bound = alias.asname or alias.name.split(".")[0]
                    if alias.name == "fastapi":
                        self.fw.fastapi_aliases.add(bound)
                    elif alias.name == "flask":
                        self.fw.flask_aliases.add(bound)
            elif isinstance(stmt, ast.ImportFrom):
                mod = stmt.module or ""
                for alias in stmt.names:
                    bound = alias.asname or alias.name
                    if mod == "fastapi":
                        if alias.name == "FastAPI":
                            self.fw.fastapi_app_ctors.add(bound)
                        elif alias.name == "APIRouter":
                            self.fw.fastapi_router_ctors.add(bound)
                        elif alias.name == "Depends":
                            self.fw.fastapi_depends_names.add(bound)
                    elif mod == "fastapi.routing" and alias.name == "APIRouter":
                        self.fw.fastapi_router_ctors.add(bound)
                    elif mod == "fastapi.params" and alias.name == "Depends":
                        self.fw.fastapi_depends_names.add(bound)
                    elif mod == "flask":
                        if alias.name == "Flask":
                            self.fw.flask_app_ctors.add(bound)
                        elif alias.name == "Blueprint":
                            self.fw.flask_bp_ctors.add(bound)
                    elif mod == "pydantic":
                        if alias.name == "BaseModel":
                            self.fw.pydantic_base_models.add(bound)
                        elif alias.name == "Field":
                            self.fw.pydantic_field_names.add(bound)
                    elif mod == "dataclasses" and alias.name == "dataclass":
                        self.fw.dataclass_decorators.add(bound)
                    elif mod == "typing" and alias.name == "TypedDict":
                        self.fw.typed_dict_names.add(bound)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._collect_framework_imports(stmt.body)
            elif isinstance(stmt, ast.If):
                self._collect_framework_imports(stmt.body)
                self._collect_framework_imports(stmt.orelse)
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                self._collect_framework_imports(stmt.body)
                self._collect_framework_imports(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                self._collect_framework_imports(stmt.body)
            elif isinstance(stmt, ast.Try):
                self._collect_framework_imports(stmt.body)
                self._collect_framework_imports(stmt.orelse)
                self._collect_framework_imports(stmt.finalbody)
                for handler in stmt.handlers:
                    self._collect_framework_imports(handler.body)

    def _walk_block(
        self,
        stmts: list[ast.stmt],
        *,
        parent_symbol_id: str | None,
        qual_prefix: tuple[str, ...],
        in_class: bool,
        scope_depth: int,
    ) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                self._handle_import(stmt, scope_symbol_id=parent_symbol_id)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                self._handle_receiver_assignment(stmt, scope_symbol_id=parent_symbol_id)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                self._handle_router_registration_call(stmt.value, scope_symbol_id=parent_symbol_id)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._handle_function(
                    stmt,
                    parent_symbol_id=parent_symbol_id,
                    qual_prefix=qual_prefix,
                    in_class=in_class,
                    scope_depth=scope_depth,
                )
            elif isinstance(stmt, ast.ClassDef):
                self._handle_class(
                    stmt,
                    parent_symbol_id=parent_symbol_id,
                    qual_prefix=qual_prefix,
                    scope_depth=scope_depth,
                )
            elif isinstance(stmt, ast.If):
                self._walk_block(
                    stmt.body,
                    parent_symbol_id=parent_symbol_id,
                    qual_prefix=qual_prefix,
                    in_class=in_class,
                    scope_depth=scope_depth,
                )
                self._walk_block(
                    stmt.orelse,
                    parent_symbol_id=parent_symbol_id,
                    qual_prefix=qual_prefix,
                    in_class=in_class,
                    scope_depth=scope_depth,
                )
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                self._walk_block(
                    stmt.body,
                    parent_symbol_id=parent_symbol_id,
                    qual_prefix=qual_prefix,
                    in_class=in_class,
                    scope_depth=scope_depth,
                )
                self._walk_block(
                    stmt.orelse,
                    parent_symbol_id=parent_symbol_id,
                    qual_prefix=qual_prefix,
                    in_class=in_class,
                    scope_depth=scope_depth,
                )
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                self._walk_block(
                    stmt.body,
                    parent_symbol_id=parent_symbol_id,
                    qual_prefix=qual_prefix,
                    in_class=in_class,
                    scope_depth=scope_depth,
                )
            elif isinstance(stmt, ast.Try):
                self._walk_block(
                    stmt.body,
                    parent_symbol_id=parent_symbol_id,
                    qual_prefix=qual_prefix,
                    in_class=in_class,
                    scope_depth=scope_depth,
                )
                self._walk_block(
                    stmt.orelse,
                    parent_symbol_id=parent_symbol_id,
                    qual_prefix=qual_prefix,
                    in_class=in_class,
                    scope_depth=scope_depth,
                )
                self._walk_block(
                    stmt.finalbody,
                    parent_symbol_id=parent_symbol_id,
                    qual_prefix=qual_prefix,
                    in_class=in_class,
                    scope_depth=scope_depth,
                )
                for handler in stmt.handlers:
                    self._walk_block(
                        handler.body,
                        parent_symbol_id=parent_symbol_id,
                        qual_prefix=qual_prefix,
                        in_class=in_class,
                        scope_depth=scope_depth,
                    )
            elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    self._walk_block(
                        case.body,
                        parent_symbol_id=parent_symbol_id,
                        qual_prefix=qual_prefix,
                        in_class=in_class,
                        scope_depth=scope_depth,
                    )

    def _handle_import(
        self,
        stmt: ast.Import | ast.ImportFrom,
        *,
        scope_symbol_id: str | None,
    ) -> None:
        loc = self._loc(stmt)
        if isinstance(stmt, ast.Import):
            for idx, alias in enumerate(stmt.names):
                raw_mod = alias.name
                bound_alias = alias.asname or raw_mod.split(".")[0]
                is_internal = raw_mod in self.known_modules
                resolved = raw_mod if is_internal else None
                status = "INTERNAL_MODULE" if is_internal else "EXTERNAL"
                imp_id = f"imp:{self.module_name}:{loc.line_start}:{loc.char_col_start}:{idx}"
                self.imports.append(
                    IndexedImport(
                        import_id=imp_id,
                        module_name=self.module_name,
                        scope_symbol_id=scope_symbol_id,
                        raw_module=raw_mod,
                        imported_name="",
                        alias=bound_alias,
                        is_from_import=False,
                        is_relative=False,
                        relative_level=0,
                        resolved_module=resolved,
                        resolution_status=status,
                        location=loc,
                    )
                )
            return

        level = stmt.level or 0
        is_rel = level > 0
        raw_mod = stmt.module or ""
        resolved_base, rel_ok = _resolve_relative_module(
            self.module_name,
            self.is_package,
            raw_mod,
            level,
        )
        if is_rel and not rel_ok:
            self._add_diagnostic(
                severity=ScanIssueSeverity.WARNING,
                code="UNRESOLVED_RELATIVE_IMPORT",
                message=f"Relative import level {level} escapes package root in {self.module_name}.",
                line=loc.line_start,
            )

        for idx, alias in enumerate(stmt.names):
            imported_name = alias.name
            bound_alias = alias.asname or imported_name
            imp_id = f"imp:{self.module_name}:{loc.line_start}:{loc.char_col_start}:{idx}"

            if imported_name == "*":
                self._add_diagnostic(
                    severity=ScanIssueSeverity.WARNING,
                    code="WILDCARD_IMPORT",
                    message=f"Wildcard import from '{raw_mod or '.'}' limits static symbol resolution.",
                    line=loc.line_start,
                )
                self.imports.append(
                    IndexedImport(
                        import_id=imp_id,
                        module_name=self.module_name,
                        scope_symbol_id=scope_symbol_id,
                        raw_module=raw_mod,
                        imported_name="*",
                        alias="*",
                        is_from_import=True,
                        is_relative=is_rel,
                        relative_level=level,
                        resolved_module=resolved_base if rel_ok else None,
                        resolution_status="WILDCARD",
                        location=loc,
                    )
                )
                continue

            if not rel_ok:
                status = "UNRESOLVED_RELATIVE"
                resolved_mod = None
            else:
                candidate_submod = (
                    f"{resolved_base}.{imported_name}" if resolved_base else imported_name
                )
                if candidate_submod in self.known_modules:
                    resolved_mod = candidate_submod
                    status = "INTERNAL_MODULE"
                elif resolved_base and resolved_base in self.known_modules:
                    resolved_mod = resolved_base
                    status = "INTERNAL_SYMBOL"
                else:
                    resolved_mod = None
                    status = "EXTERNAL"

            self.imports.append(
                IndexedImport(
                    import_id=imp_id,
                    module_name=self.module_name,
                    scope_symbol_id=scope_symbol_id,
                    raw_module=raw_mod,
                    imported_name=imported_name,
                    alias=bound_alias,
                    is_from_import=True,
                    is_relative=is_rel,
                    relative_level=level,
                    resolved_module=resolved_mod,
                    resolution_status=status,
                    location=loc,
                )
            )

    def _classify_constructor(self, call: ast.Call) -> tuple[FrameworkKind, str] | None:
        dotted = _dotted_expr(call.func)
        if not dotted:
            return None
        if dotted in self.fw.fastapi_app_ctors or any(
            dotted == f"{alias}.FastAPI" for alias in self.fw.fastapi_aliases
        ):
            return FrameworkKind.FASTAPI, "app"
        if dotted in self.fw.fastapi_router_ctors or any(
            dotted == f"{alias}.APIRouter" for alias in self.fw.fastapi_aliases
        ):
            return FrameworkKind.FASTAPI, "router"
        if dotted in self.fw.flask_app_ctors or any(
            dotted == f"{alias}.Flask" for alias in self.fw.flask_aliases
        ):
            return FrameworkKind.FLASK, "app"
        if dotted in self.fw.flask_bp_ctors or any(
            dotted == f"{alias}.Blueprint" for alias in self.fw.flask_aliases
        ):
            return FrameworkKind.FLASK, "blueprint"
        return None

    def _handle_receiver_assignment(
        self,
        stmt: ast.Assign | ast.AnnAssign,
        *,
        scope_symbol_id: str | None,
        emit_diagnostics: bool = True,
    ) -> None:
        value = stmt.value
        if not isinstance(value, ast.Call):
            return
        classified = self._classify_constructor(value)
        if classified is None:
            return
        framework, kind = classified

        prefix = ""
        is_dynamic = False
        prefix_kw = "url_prefix" if framework == FrameworkKind.FLASK else "prefix"
        prefix_node = _keyword_arg(value, prefix_kw)
        if prefix_node is not None:
            lit = _string_literal(prefix_node)
            if lit is None:
                is_dynamic = True
                if emit_diagnostics:
                    self._add_diagnostic(
                        severity=ScanIssueSeverity.WARNING,
                        code="DYNAMIC_ROUTE_PREFIX",
                        message=f"Non-literal {prefix_kw} on {kind} constructor in {self.module_name}.",
                        line=stmt.lineno,
                    )
            else:
                prefix = lit

        targets: list[ast.expr] = (
            list(stmt.targets) if isinstance(stmt, ast.Assign) else [stmt.target]
        )
        for tgt in targets:
            if isinstance(tgt, ast.Name):
                binding = _ReceiverBinding(
                    var_name=tgt.id,
                    framework=framework,
                    kind=kind,
                    prefix=prefix,
                    is_dynamic_prefix=is_dynamic,
                    scope_symbol_id=scope_symbol_id,
                )
                self._receiver_scopes[-1][tgt.id] = binding

    def _lookup_receiver(self, var_name: str) -> _ReceiverBinding | None:
        for scope in reversed(self._receiver_scopes):
            if var_name in scope:
                return scope[var_name]
        return None

    def _lookup_mounted_prefix(self, var_name: str) -> tuple[str, bool]:
        for scope in reversed(self._mounted_prefixes):
            if var_name in scope:
                return scope[var_name]
        return "", False

    def _handle_router_registration_call(
        self,
        call: ast.Call,
        *,
        scope_symbol_id: str | None,
        record_registration: bool = True,
    ) -> None:
        if not isinstance(call.func, ast.Attribute):
            return
        method_name = call.func.attr
        if method_name not in {"include_router", "register_blueprint"}:
            return
        if not isinstance(call.func.value, ast.Name):
            return
        parent_name = call.func.value.id
        parent_binding = self._lookup_receiver(parent_name)
        if parent_binding is None:
            return

        if not call.args or not isinstance(call.args[0], ast.Name):
            return
        child_name = call.args[0].id
        framework = (
            FrameworkKind.FASTAPI if method_name == "include_router" else FrameworkKind.FLASK
        )
        prefix_kw = "prefix" if framework == FrameworkKind.FASTAPI else "url_prefix"
        prefix_node = _keyword_arg(call, prefix_kw)
        prefix = ""
        is_dynamic = False
        if prefix_node is not None:
            lit = _string_literal(prefix_node)
            if lit is None:
                is_dynamic = True
                if record_registration:
                    self._add_diagnostic(
                        severity=ScanIssueSeverity.WARNING,
                        code="DYNAMIC_ROUTE_PREFIX",
                        message=f"Non-literal {prefix_kw} in {method_name}({child_name}) in {self.module_name}.",
                        line=call.lineno,
                    )
            else:
                prefix = lit

        self._mounted_prefixes[-1][child_name] = (prefix, is_dynamic)
        if not record_registration:
            return
        loc = self._loc(call)
        reg_id = f"reg:{self.module_name}:{loc.line_start}:{loc.char_col_start}:{parent_name}:{child_name}"
        self.router_registrations.append(
            IndexedRouterRegistration(
                registration_id=reg_id,
                module_name=self.module_name,
                scope_symbol_id=scope_symbol_id,
                framework=framework,
                parent_receiver=parent_name,
                child_receiver=child_name,
                prefix=prefix,
                is_dynamic_prefix=is_dynamic,
                location=loc,
            )
        )

    def _is_depends_call(self, node: ast.AST | None) -> ast.Call | None:
        if not isinstance(node, ast.Call):
            return None
        dotted = _dotted_expr(node.func)
        if not dotted:
            return None
        if dotted in self.fw.fastapi_depends_names or any(
            dotted == f"{alias}.Depends" for alias in self.fw.fastapi_aliases
        ):
            return node
        return None

    def _extract_depends_from_function(
        self,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        *,
        handler_symbol_id: str,
    ) -> tuple[str, ...]:
        di_ids: list[str] = []
        args = fn.args
        pos_all = list(args.posonlyargs) + list(args.args)
        num_pos_defaults = len(args.defaults)
        first_default_idx = len(pos_all) - num_pos_defaults

        param_pairs: list[tuple[ast.arg, ast.AST | None]] = []
        for idx, arg in enumerate(pos_all):
            def_node = args.defaults[idx - first_default_idx] if idx >= first_default_idx else None
            param_pairs.append((arg, def_node))
        for idx, arg in enumerate(args.kwonlyargs):
            def_node = args.kw_defaults[idx] if idx < len(args.kw_defaults) else None
            param_pairs.append((arg, def_node))

        for arg, def_node in param_pairs:
            depends_calls: list[ast.Call] = []
            dc = self._is_depends_call(def_node)
            if dc is not None:
                depends_calls.append(dc)

            # Also inspect Annotated[T, Depends(...)]
            if isinstance(arg.annotation, ast.Subscript):
                base_name = _dotted_expr(arg.annotation.value)
                if base_name in {"Annotated", "typing.Annotated"}:
                    slc = arg.annotation.slice
                    elts = list(slc.elts) if isinstance(slc, ast.Tuple) else [slc]
                    for elt in elts[1:]:
                        ann_dc = self._is_depends_call(elt)
                        if ann_dc is not None:
                            depends_calls.append(ann_dc)

            for dc_idx, dcall in enumerate(depends_calls):
                target_node = dcall.args[0] if dcall.args else _keyword_arg(dcall, "dependency")
                target_expr = (
                    format_ast_expr(target_node, max_chars=self.scanner_limits.max_format_chars)
                    if target_node is not None
                    else "<unspecified>"
                )
                loc = self._loc(dcall)
                di_id = f"di:{self.module_name}:{loc.line_start}:{loc.char_col_start}:{arg.arg}:{dc_idx}"
                self.dependency_injections.append(
                    IndexedDependencyInjection(
                        di_id=di_id,
                        module_name=self.module_name,
                        handler_symbol_id=handler_symbol_id,
                        parameter_name=arg.arg,
                        dependency_target=target_expr,
                        location=loc,
                    )
                )
                di_ids.append(di_id)

        return tuple(di_ids)

    def _extract_routes_for_function(
        self,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        *,
        symbol_id: str,
        qualified_name: str,
        scope_symbol_id: str | None,
        di_ids: tuple[str, ...],
    ) -> None:
        is_async = isinstance(fn, ast.AsyncFunctionDef)
        for dec in fn.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            dec_method = dec.func.attr
            if dec_method not in _ROUTE_LIKE_DECORATORS:
                continue
            if not isinstance(dec.func.value, ast.Name):
                continue
            receiver_name = dec.func.value.id
            binding = self._lookup_receiver(receiver_name)
            if binding is None:
                continue

            # Resolve path
            path_node = dec.args[0] if dec.args else _keyword_arg(dec, "path")
            if path_node is None and binding.framework == FrameworkKind.FLASK:
                path_node = _keyword_arg(dec, "rule")
            raw_path = _string_literal(path_node)
            if raw_path is None:
                continue

            mount_prefix, _ = self._lookup_mounted_prefix(receiver_name)
            combined_prefix = _join_route_paths(mount_prefix, binding.prefix) if (mount_prefix or binding.prefix) else ""
            full_path = _join_route_paths(combined_prefix, raw_path)

            if dec_method in _FASTAPI_METHOD_DECORATORS and (
                binding.framework == FrameworkKind.FASTAPI or dec_method in _FLASK_METHOD_DECORATORS
            ):
                http_methods = [dec_method.upper()]
            else:
                methods_node = _keyword_arg(dec, "methods")
                extracted_methods = _extract_str_list(methods_node)
                http_methods = extracted_methods if extracted_methods else ["GET"]

            resp_node = _keyword_arg(dec, "response_model")
            response_model = (
                format_ast_expr(resp_node, max_chars=self.scanner_limits.max_format_chars)
                if resp_node is not None
                else ""
            )
            status_node = _keyword_arg(dec, "status_code")
            status_code = (
                format_ast_expr(status_node, max_chars=self.scanner_limits.max_format_chars)
                if status_node is not None
                else ""
            )

            loc = self._loc(dec)
            for http_method in http_methods:
                if self.route_budget_remaining <= 0:
                    self.truncated = True
                    return
                self.route_budget_remaining -= 1
                route_id = (
                    f"route:{self.module_name}:{http_method}:{full_path}:"
                    f"{loc.line_start}:{loc.char_col_start}"
                )
                self.routes.append(
                    IndexedRoute(
                        route_id=route_id,
                        framework=binding.framework,
                        http_method=http_method,
                        path=full_path,
                        raw_path=raw_path,
                        prefix=combined_prefix,
                        handler_symbol_id=symbol_id,
                        handler_name=fn.name,
                        handler_qualified_name=qualified_name,
                        module_name=self.module_name,
                        scope_symbol_id=scope_symbol_id,
                        receiver_name=receiver_name,
                        is_async=is_async,
                        dependency_injection_ids=di_ids,
                        response_model=response_model,
                        status_code=status_code,
                        location=loc,
                    )
                )

    def _handle_function(
        self,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        *,
        parent_symbol_id: str | None,
        qual_prefix: tuple[str, ...],
        in_class: bool,
        scope_depth: int,
    ) -> None:
        if scope_depth > self.index_limits.max_scope_depth:
            self._add_diagnostic(
                severity=ScanIssueSeverity.WARNING,
                code="SCOPE_DEPTH_EXCEEDED",
                message=f"Scope depth exceeded {self.index_limits.max_scope_depth} at '{fn.name}'.",
                line=fn.lineno,
            )
            return
        if self.symbol_budget_remaining <= 0:
            self.truncated = True
            return
        self.symbol_budget_remaining -= 1

        loc = self._loc(fn)
        qual_parts = (*qual_prefix, fn.name)
        qualified_name = ".".join(qual_parts)
        symbol_id = f"sym:{self.module_name}:{qualified_name}:{loc.line_start}:{loc.char_col_start}"

        decorators = tuple(
            format_ast_expr(d, max_chars=self.scanner_limits.max_format_chars)
            for d in fn.decorator_list
        )
        is_classmethod = any(d == "classmethod" for d in decorators)
        is_staticmethod = any(d == "staticmethod" for d in decorators)
        is_property = any(d == "property" or d.endswith(".setter") for d in decorators)

        is_async = isinstance(fn, ast.AsyncFunctionDef)
        if in_class:
            kind = SymbolKind.ASYNC_METHOD if is_async else SymbolKind.METHOD
        else:
            kind = SymbolKind.ASYNC_FUNCTION if is_async else SymbolKind.FUNCTION

        self.symbols.append(
            IndexedSymbol(
                symbol_id=symbol_id,
                module_name=self.module_name,
                name=fn.name,
                qualified_name=qualified_name,
                kind=kind,
                parent_symbol_id=parent_symbol_id,
                scope_depth=scope_depth,
                is_nested=scope_depth > 0,
                decorators=decorators,
                bases=(),
                parameters=_extract_parameters(
                    fn, max_format_chars=self.scanner_limits.max_format_chars
                ),
                return_annotation=format_ast_expr(
                    fn.returns, max_chars=self.scanner_limits.max_format_chars
                ),
                docstring=_extract_docstring(fn, self.scanner_limits.max_excerpt_chars),
                location=loc,
                is_classmethod=is_classmethod,
                is_staticmethod=is_staticmethod,
                is_property=is_property,
            )
        )

        di_ids = self._extract_depends_from_function(fn, handler_symbol_id=symbol_id)
        self._extract_routes_for_function(
            fn,
            symbol_id=symbol_id,
            qualified_name=qualified_name,
            scope_symbol_id=parent_symbol_id,
            di_ids=di_ids,
        )

        # Enter function scope for nested definitions & factory-scoped receivers
        self._receiver_scopes.append({})
        self._mounted_prefixes.append({})
        try:
            # Also register FastAPI/Flask-typed parameters as receivers in this scope
            for arg in list(fn.args.posonlyargs) + list(args_list(fn.args)) + list(fn.args.kwonlyargs):
                ann = format_ast_expr(arg.annotation, max_chars=self.scanner_limits.max_format_chars)
                if ann in self.fw.fastapi_app_ctors or any(
                    ann == f"{a}.FastAPI" for a in self.fw.fastapi_aliases
                ):
                    self._receiver_scopes[-1][arg.arg] = _ReceiverBinding(
                        var_name=arg.arg,
                        framework=FrameworkKind.FASTAPI,
                        kind="app",
                        prefix="",
                        is_dynamic_prefix=False,
                        scope_symbol_id=symbol_id,
                    )
                elif ann in self.fw.flask_app_ctors or any(
                    ann == f"{a}.Flask" for a in self.fw.flask_aliases
                ):
                    self._receiver_scopes[-1][arg.arg] = _ReceiverBinding(
                        var_name=arg.arg,
                        framework=FrameworkKind.FLASK,
                        kind="app",
                        prefix="",
                        is_dynamic_prefix=False,
                        scope_symbol_id=symbol_id,
                    )

            self._prescan_receivers_and_mounts(fn.body)
            self._walk_block(
                fn.body,
                parent_symbol_id=symbol_id,
                qual_prefix=(*qual_parts, "<locals>"),
                in_class=False,
                scope_depth=scope_depth + 1,
            )
        finally:
            self._receiver_scopes.pop()
            self._mounted_prefixes.pop()

    def _extract_schema_if_applicable(
        self,
        cls: ast.ClassDef,
        *,
        symbol_id: str,
        qualified_name: str,
        bases: tuple[str, ...],
        decorators: tuple[str, ...],
        loc: CodeLocation,
    ) -> None:
        schema_kind: str | None = None
        if any(
            b in self.fw.pydantic_base_models or b == "pydantic.BaseModel" or b == "BaseModel"
            for b in bases
        ):
            schema_kind = "PYDANTIC_BASE_MODEL"
        elif any(
            d in self.fw.dataclass_decorators
            or d.startswith("dataclass(")
            or d.startswith("dataclasses.dataclass")
            or d == "dataclasses.dataclass"
            for d in decorators
        ):
            schema_kind = "DATACLASS"
        elif any(b in self.fw.typed_dict_names or b == "TypedDict" for b in bases):
            schema_kind = "TYPED_DICT"

        if schema_kind is None:
            return

        fields: list[IndexedField] = []
        for stmt in cls.body:
            if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
                continue
            field_loc = self._loc(stmt)
            ann_str = format_ast_expr(
                stmt.annotation, max_chars=self.scanner_limits.max_format_chars
            )
            constraints: list[str] = []
            default_repr = ""
            if stmt.value is None:
                requiredness = FieldRequiredness.REQUIRED
            else:
                default_repr = format_ast_expr(
                    stmt.value, max_chars=self.scanner_limits.max_format_chars
                )
                if isinstance(stmt.value, ast.Call):
                    fn_name = _dotted_expr(stmt.value.func) or ""
                    if fn_name in self.fw.pydantic_field_names or fn_name in {
                        "Field",
                        "pydantic.Field",
                    }:
                        has_explicit_default = False
                        for kw in stmt.value.keywords:
                            if kw.arg in {"default", "default_factory"}:
                                has_explicit_default = not (
                                    isinstance(kw.value, ast.Constant)
                                    and kw.value.value is Ellipsis
                                )
                            elif kw.arg in _FIELD_CONSTRAINT_KEYS:
                                val_s = format_ast_expr(
                                    kw.value, max_chars=self.scanner_limits.max_format_chars
                                )
                                constraints.append(f"{kw.arg}={val_s}")
                        if stmt.value.args:
                            first_arg = stmt.value.args[0]
                            if not (
                                isinstance(first_arg, ast.Constant)
                                and first_arg.value is Ellipsis
                            ):
                                has_explicit_default = True
                        requiredness = (
                            FieldRequiredness.OPTIONAL
                            if has_explicit_default
                            else FieldRequiredness.REQUIRED
                        )
                    else:
                        requiredness = FieldRequiredness.OPTIONAL
                else:
                    requiredness = FieldRequiredness.OPTIONAL

            fields.append(
                IndexedField(
                    name=stmt.target.id,
                    type_annotation=ann_str,
                    requiredness=requiredness,
                    default_repr=default_repr,
                    constraints=tuple(constraints),
                    location=field_loc,
                )
            )

        schema_id = f"schema:{self.module_name}:{qualified_name}:{loc.line_start}:{loc.char_col_start}"
        self.schemas.append(
            IndexedSchema(
                schema_id=schema_id,
                symbol_id=symbol_id,
                module_name=self.module_name,
                name=cls.name,
                qualified_name=qualified_name,
                schema_kind=schema_kind,
                bases=bases,
                fields=tuple(fields),
                location=loc,
            )
        )

    def _handle_class(
        self,
        cls: ast.ClassDef,
        *,
        parent_symbol_id: str | None,
        qual_prefix: tuple[str, ...],
        scope_depth: int,
    ) -> None:
        if scope_depth > self.index_limits.max_scope_depth:
            self._add_diagnostic(
                severity=ScanIssueSeverity.WARNING,
                code="SCOPE_DEPTH_EXCEEDED",
                message=f"Scope depth exceeded {self.index_limits.max_scope_depth} at class '{cls.name}'.",
                line=cls.lineno,
            )
            return
        if self.symbol_budget_remaining <= 0:
            self.truncated = True
            return
        self.symbol_budget_remaining -= 1

        loc = self._loc(cls)
        qual_parts = (*qual_prefix, cls.name)
        qualified_name = ".".join(qual_parts)
        symbol_id = f"sym:{self.module_name}:{qualified_name}:{loc.line_start}:{loc.char_col_start}"

        decorators = tuple(
            format_ast_expr(d, max_chars=self.scanner_limits.max_format_chars)
            for d in cls.decorator_list
        )
        bases = tuple(
            format_ast_expr(b, max_chars=self.scanner_limits.max_format_chars)
            for b in cls.bases
        )

        self.symbols.append(
            IndexedSymbol(
                symbol_id=symbol_id,
                module_name=self.module_name,
                name=cls.name,
                qualified_name=qualified_name,
                kind=SymbolKind.CLASS,
                parent_symbol_id=parent_symbol_id,
                scope_depth=scope_depth,
                is_nested=scope_depth > 0,
                decorators=decorators,
                bases=bases,
                parameters=(),
                return_annotation="",
                docstring=_extract_docstring(cls, self.scanner_limits.max_excerpt_chars),
                location=loc,
            )
        )

        self._extract_schema_if_applicable(
            cls,
            symbol_id=symbol_id,
            qualified_name=qualified_name,
            bases=bases,
            decorators=decorators,
            loc=loc,
        )

        self._receiver_scopes.append({})
        self._mounted_prefixes.append({})
        try:
            self._walk_block(
                cls.body,
                parent_symbol_id=symbol_id,
                qual_prefix=qual_parts,
                in_class=True,
                scope_depth=scope_depth + 1,
            )
        finally:
            self._receiver_scopes.pop()
            self._mounted_prefixes.pop()


def args_list(args: ast.arguments) -> list[ast.arg]:
    return list(args.args)


def _convert_scan_issues(issues: tuple[ScanIssue, ...]) -> list[IndexDiagnostic]:
    converted: list[IndexDiagnostic] = []
    for idx, issue in enumerate(issues):
        line = getattr(issue, "line", None)
        diag_id = f"diag:{issue.relative_path}:{issue.code}:{line or 0}:{idx}"
        converted.append(
            IndexDiagnostic(
                diagnostic_id=diag_id,
                severity=issue.severity,
                code=issue.code,
                message=issue.message,
                relative_path=issue.relative_path,
                line=line,
            )
        )
    return converted


def build_codebase_index(
    root_path: str | Path,
    limits: ScannerLimits | None = None,
    *,
    index_limits: IndexLimits | None = None,
) -> CodebaseIndex:
    """Build a deterministic, bounded ``CodebaseIndex`` for ``root_path``."""
    active_scanner_limits = limits if limits is not None else ScannerLimits()
    if not isinstance(active_scanner_limits, ScannerLimits):
        raise ValueError("limits must be a ScannerLimits instance.")

    active_index_limits = index_limits if index_limits is not None else IndexLimits()
    if not isinstance(active_index_limits, IndexLimits):
        raise ValueError("index_limits must be an IndexLimits instance.")

    scan_res: ScanResult = scan_project(root_path, limits=active_scanner_limits)
    truncated = scan_res.truncated

    # Pre-compute module names for deterministic ordering and internal import resolution
    file_modules: list[tuple[ScannedFile, str, bool]] = []
    for scanned in scan_res.scanned_files:
        mod_name, is_pkg = module_name_for_path(scanned.file_record.relative_path)
        file_modules.append((scanned, mod_name, is_pkg))
    file_modules.sort(key=lambda item: item[0].file_record.relative_path)
    known_modules = frozenset(mod_name for _, mod_name, _ in file_modules)

    all_modules: list[IndexedModule] = []
    all_symbols: list[IndexedSymbol] = []
    all_imports: list[IndexedImport] = []
    all_routes: list[IndexedRoute] = []
    all_registrations: list[IndexedRouterRegistration] = []
    all_schemas: list[IndexedSchema] = []
    all_dis: list[IndexedDependencyInjection] = []
    all_diagnostics: list[IndexDiagnostic] = _convert_scan_issues(scan_res.issues)

    symbol_budget = active_index_limits.max_symbols
    route_budget = active_index_limits.max_routes
    diag_budget = max(0, active_index_limits.max_diagnostics - len(all_diagnostics))
    if len(all_diagnostics) > active_index_limits.max_diagnostics:
        all_diagnostics = all_diagnostics[: active_index_limits.max_diagnostics]
        truncated = True

    for scanned, mod_name, is_pkg in file_modules:
        rel_path = scanned.file_record.relative_path
        line_count = len(scanned.source_text.splitlines())
        package_name = (
            mod_name
            if is_pkg
            else (mod_name.rsplit(".", 1)[0] if "." in mod_name else "")
        )

        try:
            tree = ast.parse(
                scanned.source_text,
                filename=rel_path,
                type_comments=False,
            )
        except (SyntaxError, RecursionError, ValueError) as exc:
            line = getattr(exc, "lineno", None)
            if diag_budget > 0:
                diag_budget -= 1
                all_diagnostics.append(
                    IndexDiagnostic(
                        diagnostic_id=f"diag:{rel_path}:SYNTAX_ERROR:{line or 0}:{len(all_diagnostics)}",
                        severity=ScanIssueSeverity.ERROR,
                        code="SYNTAX_ERROR",
                        message=f"SyntaxError parsing {rel_path}: {exc}",
                        relative_path=rel_path,
                        line=line,
                    )
                )
            else:
                truncated = True
            all_modules.append(
                IndexedModule(
                    module_name=mod_name,
                    relative_path=rel_path,
                    file_sha256=scanned.file_record.file_sha256,
                    is_package=is_pkg,
                    package_name=package_name,
                    line_count=line_count,
                    ast_node_count=0,
                    symbol_ids=(),
                    import_ids=(),
                    route_ids=(),
                    schema_ids=(),
                    dependency_injection_ids=(),
                    parse_status="SYNTAX_ERROR",
                )
            )
            continue

        within_bounds, node_count = _count_ast_bounds(
            tree,
            active_scanner_limits.max_ast_nodes,
            active_scanner_limits.max_ast_depth,
        )
        if not within_bounds:
            truncated = True
            if diag_budget > 0:
                diag_budget -= 1
                all_diagnostics.append(
                    IndexDiagnostic(
                        diagnostic_id=f"diag:{rel_path}:AST_LIMIT_EXCEEDED:0:{len(all_diagnostics)}",
                        severity=ScanIssueSeverity.SKIPPED,
                        code="AST_LIMIT_EXCEEDED",
                        message=(
                            f"AST bounds exceeded for {rel_path} "
                            f"(nodes={node_count}, max_nodes={active_scanner_limits.max_ast_nodes}, "
                            f"max_depth={active_scanner_limits.max_ast_depth})."
                        ),
                        relative_path=rel_path,
                        line=None,
                    )
                )
            all_modules.append(
                IndexedModule(
                    module_name=mod_name,
                    relative_path=rel_path,
                    file_sha256=scanned.file_record.file_sha256,
                    is_package=is_pkg,
                    package_name=package_name,
                    line_count=line_count,
                    ast_node_count=node_count,
                    symbol_ids=(),
                    import_ids=(),
                    route_ids=(),
                    schema_ids=(),
                    dependency_injection_ids=(),
                    parse_status="AST_LIMIT_EXCEEDED",
                )
            )
            continue

        indexer = _ModuleIndexer(
            scanned=scanned,
            module_name=mod_name,
            is_package=is_pkg,
            tree=tree,
            ast_node_count=node_count,
            known_modules=known_modules,
            scanner_limits=active_scanner_limits,
            index_limits=active_index_limits,
            symbol_budget_remaining=symbol_budget,
            route_budget_remaining=route_budget,
            diagnostic_budget_remaining=diag_budget,
        )
        indexer.index()

        symbol_budget = indexer.symbol_budget_remaining
        route_budget = indexer.route_budget_remaining
        diag_budget = indexer.diagnostic_budget_remaining
        if indexer.truncated:
            truncated = True

        all_symbols.extend(indexer.symbols)
        all_imports.extend(indexer.imports)
        all_routes.extend(indexer.routes)
        all_registrations.extend(indexer.router_registrations)
        all_schemas.extend(indexer.schemas)
        all_dis.extend(indexer.dependency_injections)
        all_diagnostics.extend(indexer.diagnostics)

        all_modules.append(
            IndexedModule(
                module_name=mod_name,
                relative_path=rel_path,
                file_sha256=scanned.file_record.file_sha256,
                is_package=is_pkg,
                package_name=package_name,
                line_count=line_count,
                ast_node_count=node_count,
                symbol_ids=tuple(s.symbol_id for s in indexer.symbols),
                import_ids=tuple(i.import_id for i in indexer.imports),
                route_ids=tuple(r.route_id for r in indexer.routes),
                schema_ids=tuple(sc.schema_id for sc in indexer.schemas),
                dependency_injection_ids=tuple(d.di_id for d in indexer.dependency_injections),
                parse_status="PARSED",
            )
        )

    # Deterministic sorting across every collection
    all_modules.sort(key=lambda m: (m.relative_path, m.module_name))
    all_symbols.sort(
        key=lambda s: (
            s.location.relative_path,
            s.location.line_start,
            s.location.char_col_start,
            s.qualified_name,
        )
    )
    all_imports.sort(
        key=lambda i: (
            i.location.relative_path,
            i.location.line_start,
            i.location.char_col_start,
            i.raw_module,
            i.imported_name,
            i.alias,
        )
    )
    all_routes.sort(
        key=lambda r: (
            r.location.relative_path,
            r.location.line_start,
            r.location.char_col_start,
            r.http_method,
            r.path,
        )
    )
    all_registrations.sort(
        key=lambda reg: (
            reg.location.relative_path,
            reg.location.line_start,
            reg.location.char_col_start,
            reg.parent_receiver,
            reg.child_receiver,
        )
    )
    all_schemas.sort(
        key=lambda sc: (
            sc.location.relative_path,
            sc.location.line_start,
            sc.location.char_col_start,
            sc.qualified_name,
        )
    )
    all_dis.sort(
        key=lambda d: (
            d.location.relative_path,
            d.location.line_start,
            d.location.char_col_start,
            d.parameter_name,
            d.dependency_target,
        )
    )
    all_diagnostics.sort(
        key=lambda dg: (
            dg.relative_path,
            dg.line or 0,
            dg.code,
            dg.message,
        )
    )

    preliminary_payload = _to_json_compatible(
        {
            "index_version": INDEX_VERSION,
            "modules": tuple(all_modules),
            "symbols": tuple(all_symbols),
            "imports": tuple(all_imports),
            "routes": tuple(all_routes),
            "router_registrations": tuple(all_registrations),
            "schemas": tuple(all_schemas),
            "dependency_injections": tuple(all_dis),
            "diagnostics": tuple(all_diagnostics),
            "truncated": truncated,
            "snapshot_consistent": scan_res.snapshot_consistent,
        }
    )
    index_sha256 = _compute_index_sha256(preliminary_payload)

    return CodebaseIndex(
        index_version=INDEX_VERSION,
        root_label=scan_res.root_label,
        modules=tuple(all_modules),
        symbols=tuple(all_symbols),
        imports=tuple(all_imports),
        routes=tuple(all_routes),
        router_registrations=tuple(all_registrations),
        schemas=tuple(all_schemas),
        dependency_injections=tuple(all_dis),
        diagnostics=tuple(all_diagnostics),
        truncated=truncated,
        snapshot_consistent=scan_res.snapshot_consistent,
        index_sha256=index_sha256,
    )
