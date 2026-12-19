"""Deterministic, bounded cross-module symbol resolution and call graph (M10.3).

Constructs a provenance-preserving ``CallGraph`` from an M10.2 ``CodebaseIndex``
and safely parsed ASTs without importing or executing candidate code.
"""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import asdict, dataclass, is_dataclass
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any

from featureguard.code_intel.ast_extractor import format_ast_expr, make_code_location
from featureguard.code_intel.config import CallGraphLimits, ScannerLimits
from featureguard.code_intel.index import (
    CodebaseIndex,
    IndexedImport,
    IndexedModule,
    IndexedSymbol,
)
from featureguard.code_intel.models import (
    CodeLocation,
    EvidenceOrigin,
    ScanIssueSeverity,
    SymbolKind,
)
from featureguard.code_intel.scanner import ScannedFile, scan_project

CALL_GRAPH_VERSION = "1.0"

_DYNAMIC_CALL_NAMES = frozenset({"getattr", "eval", "exec", "globals", "locals", "__import__"})


class ResolutionClassification(StrEnum):
    """Categorical resolution classification for call graph edges.

    ``CONFIRMED_OBSERVED`` is reserved strictly for runtime-observed edges
    (e.g. M4 verification instrumentation) and is never emitted by static M10.3.
    """

    CONFIRMED_OBSERVED = "confirmed_observed"
    INFERRED_STRUCTURAL = "inferred_structural"
    UNRESOLVED_DYNAMIC = "unresolved_dynamic"


class CallRelationshipKind(StrEnum):
    """Structural relationship kind represented by a call graph edge."""

    DIRECT_CALL = "direct_call"
    MODULE_QUALIFIED_CALL = "module_qualified_call"
    IMPORTED_CALL = "imported_call"
    CONSTRUCTOR_CALL = "constructor_call"
    METHOD_CALL = "method_call"
    CLASS_OR_STATIC_METHOD_CALL = "class_or_static_method_call"
    NESTED_CALL = "nested_call"
    DEPENDENCY_INJECTION = "dependency_injection"
    FRAMEWORK_ROUTE_BINDING = "framework_route_binding"
    ROUTER_REGISTRATION = "router_registration"
    DYNAMIC_CALL = "dynamic_call"


@dataclass(frozen=True)
class CallGraphNode:
    """Callable or class node in the call graph referencing an indexed symbol."""

    symbol_id: str
    module_name: str
    qualified_name: str
    kind: SymbolKind
    relative_path: str
    location: CodeLocation


@dataclass(frozen=True)
class CallGraphEdge:
    """Directed caller-to-callee or framework relationship with provenance."""

    edge_id: str
    caller_symbol_id: str
    callee_symbol_id: str | None
    relationship_kind: CallRelationshipKind
    classification: ResolutionClassification
    call_expression: str
    source_module: str
    call_site: CodeLocation
    resolution_method: str
    resolution_explanation: str
    supporting_import_ids: tuple[str, ...] = ()
    supporting_symbol_ids: tuple[str, ...] = ()
    uncertainty_reason: str = ""
    origin: EvidenceOrigin = EvidenceOrigin.INFERRED_RELATIONSHIP


@dataclass(frozen=True)
class CallGraphDiagnostic:
    """Structured diagnostic emitted during call graph construction."""

    diagnostic_id: str
    severity: ScanIssueSeverity
    code: str
    message: str
    relative_path: str
    line: int | None = None


@dataclass(frozen=True)
class CallGraph:
    """Immutable, deterministic, bounded cross-module call graph (M10.3)."""

    graph_version: str
    index_sha256: str
    limits: CallGraphLimits
    nodes: tuple[CallGraphNode, ...]
    edges: tuple[CallGraphEdge, ...]
    diagnostics: tuple[CallGraphDiagnostic, ...]
    total_call_sites: int
    resolved_edge_count: int
    unresolved_edge_count: int
    framework_edge_count: int
    is_complete: bool
    truncated: bool
    graph_sha256: str

    def get_node(self, symbol_id: str) -> CallGraphNode | None:
        """Return the ``CallGraphNode`` matching ``symbol_id``, if present."""
        for node in self.nodes:
            if node.symbol_id == symbol_id:
                return node
        return None

    def outgoing_edges(self, caller_symbol_id: str) -> tuple[CallGraphEdge, ...]:
        """Return all outgoing edges from ``caller_symbol_id``."""
        return tuple(edge for edge in self.edges if edge.caller_symbol_id == caller_symbol_id)

    def incoming_edges(self, callee_symbol_id: str) -> tuple[CallGraphEdge, ...]:
        """Return all incoming edges targeting ``callee_symbol_id``."""
        return tuple(edge for edge in self.edges if edge.callee_symbol_id == callee_symbol_id)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this graph."""
        return _to_json_compatible(self)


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


def _compute_graph_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _dotted_expr(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        owner = _dotted_expr(node.value)
        if owner is None:
            return None
        return f"{owner}.{node.attr}"
    return None


@dataclass(frozen=True)
class _ResolutionOutcome:
    callee_symbol_id: str | None
    relationship_kind: CallRelationshipKind
    classification: ResolutionClassification
    resolution_method: str
    resolution_explanation: str
    supporting_import_ids: tuple[str, ...] = ()
    supporting_symbol_ids: tuple[str, ...] = ()
    uncertainty_reason: str = ""


class _SymbolResolver:
    """Deterministic cross-module symbol resolver backed by ``CodebaseIndex``."""

    def __init__(self, index: CodebaseIndex, graph_limits: CallGraphLimits) -> None:
        self.index = index
        self.limits = graph_limits

        self.symbol_by_id: dict[str, IndexedSymbol] = {s.symbol_id: s for s in index.symbols}
        self.module_by_name: dict[str, IndexedModule] = {m.module_name: m for m in index.modules}

        # Top-level symbols by (module_name, name) -> list[IndexedSymbol] (deterministic order)
        self.top_symbols_by_mod_name: dict[tuple[str, str], list[IndexedSymbol]] = {}
        # Child symbols by parent_symbol_id -> dict[name, list[IndexedSymbol]]
        self.children_by_parent: dict[str, dict[str, list[IndexedSymbol]]] = {}
        for sym in index.symbols:
            if sym.parent_symbol_id is None:
                self.top_symbols_by_mod_name.setdefault((sym.module_name, sym.name), []).append(sym)
            else:
                self.children_by_parent.setdefault(sym.parent_symbol_id, {}).setdefault(
                    sym.name, []
                ).append(sym)

        # Imports by (module_name, scope_symbol_id_or_none) -> dict[alias, list[IndexedImport]]
        self.imports_by_scope: dict[tuple[str, str | None], dict[str, list[IndexedImport]]] = {}
        self.wildcard_modules: set[str] = set()
        for imp in index.imports:
            self.imports_by_scope.setdefault((imp.module_name, imp.scope_symbol_id), {}).setdefault(
                imp.alias, []
            ).append(imp)
            if imp.resolution_status == "WILDCARD":
                self.wildcard_modules.add(imp.module_name)

        # Unambiguous module suffix map for package-relative root invocations (e.g. app/ vs repo root)
        suffix_hits: dict[str, list[str]] = {}
        for mod in index.modules:
            parts = mod.module_name.split(".")
            for i in range(len(parts)):
                sfx = ".".join(parts[i:])
                suffix_hits.setdefault(sfx, []).append(mod.module_name)
        self.unique_suffix_to_module: dict[str, str] = {
            sfx: mods[0] for sfx, mods in suffix_hits.items() if len(mods) == 1
        }

    def _resolve_import_module(self, imp: IndexedImport) -> tuple[str | None, str]:
        """Return ``(target_module_name, note)`` for an ``IndexedImport``."""
        if imp.resolved_module is not None and imp.resolved_module in self.module_by_name:
            return imp.resolved_module, ""

        # Conservative unique suffix fallback for sub-directory roots (e.g. app/ importing pkg.app.store)
        raw = imp.raw_module
        if raw and not imp.is_relative:
            parts = raw.split(".")
            for i in range(len(parts)):
                cand = ".".join(parts[i:])
                if cand in self.unique_suffix_to_module:
                    return self.unique_suffix_to_module[cand], f" via unique module suffix '{cand}'"
        return None, ""

    def _resolve_symbol_in_module(
        self,
        module_name: str,
        symbol_name: str,
        *,
        depth: int = 0,
        visited: frozenset[tuple[str, str]] = frozenset(),
    ) -> tuple[list[IndexedSymbol], list[str], str]:
        """Resolve ``symbol_name`` in ``module_name``, following explicit re-exports safely.

        Returns ``(candidate_symbols, supporting_import_ids, note)``.
        """
        if depth > self.limits.max_resolution_depth or (module_name, symbol_name) in visited:
            return [], [], "resolution depth or import cycle limit reached"
        visited = visited | {(module_name, symbol_name)}

        direct = self.top_symbols_by_mod_name.get((module_name, symbol_name), [])
        if direct:
            return direct[: self.limits.max_resolution_candidates], [], ""

        mod_imports = self.imports_by_scope.get((module_name, None), {}).get(symbol_name, [])
        for imp in mod_imports:
            if imp.is_from_import and imp.imported_name not in {"", "*"}:
                target_mod, note = self._resolve_import_module(imp)
                if target_mod is not None:
                    syms, sub_imps, sub_note = self._resolve_symbol_in_module(
                        target_mod,
                        imp.imported_name,
                        depth=depth + 1,
                        visited=visited,
                    )
                    if syms:
                        return syms, [imp.import_id, *sub_imps], note or sub_note
        return [], [], ""

    def resolve_name_in_scope(
        self,
        name: str,
        *,
        module_name: str,
        scope_chain: tuple[str, ...],
        enclosing_class_id: str | None = None,
    ) -> _ResolutionOutcome:
        """Resolve an unqualified identifier ``name`` from innermost to outermost lexical scope."""
        # 1. Check local and enclosing function scopes (lexical closures)
        for idx, scope_id in enumerate(reversed(scope_chain)):
            children = self.children_by_parent.get(scope_id, {}).get(name, [])
            if len(children) == 1:
                target = children[0]
                is_constructor = target.kind == SymbolKind.CLASS
                rel_kind = (
                    CallRelationshipKind.CONSTRUCTOR_CALL
                    if is_constructor
                    else (CallRelationshipKind.NESTED_CALL if idx > 0 or target.is_nested else CallRelationshipKind.DIRECT_CALL)
                )
                return _ResolutionOutcome(
                    callee_symbol_id=target.symbol_id,
                    relationship_kind=rel_kind,
                    classification=ResolutionClassification.INFERRED_STRUCTURAL,
                    resolution_method="enclosing_scope" if idx > 0 else "local_scope",
                    resolution_explanation=(
                        f"Resolved '{name}' to lexical {'enclosing' if idx > 0 else 'local'} "
                        f"symbol '{target.qualified_name}'."
                    ),
                    supporting_symbol_ids=(target.symbol_id,),
                )
            if len(children) > 1:
                return _ResolutionOutcome(
                    callee_symbol_id=None,
                    relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
                    classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                    resolution_method="ambiguous_local_definition",
                    resolution_explanation=f"Multiple conditional definitions for '{name}' in scope.",
                    supporting_symbol_ids=tuple(
                        c.symbol_id for c in children[: self.limits.max_resolution_candidates]
                    ),
                    uncertainty_reason=f"Ambiguous: {len(children)} definitions of '{name}' in scope.",
                )

            # Check local imports inside this function scope
            local_imps = self.imports_by_scope.get((module_name, scope_id), {}).get(name, [])
            if local_imps:
                return self._resolve_via_imports(name, local_imps, module_name)

        # 2. Check module top-level symbols
        mod_syms = self.top_symbols_by_mod_name.get((module_name, name), [])
        if len(mod_syms) == 1:
            target = mod_syms[0]
            rel_kind = (
                CallRelationshipKind.CONSTRUCTOR_CALL
                if target.kind == SymbolKind.CLASS
                else CallRelationshipKind.DIRECT_CALL
            )
            return _ResolutionOutcome(
                callee_symbol_id=target.symbol_id,
                relationship_kind=rel_kind,
                classification=ResolutionClassification.INFERRED_STRUCTURAL,
                resolution_method="module_scope",
                resolution_explanation=f"Resolved '{name}' to module symbol '{target.qualified_name}'.",
                supporting_symbol_ids=(target.symbol_id,),
            )
        if len(mod_syms) > 1:
            return _ResolutionOutcome(
                callee_symbol_id=None,
                relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
                classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                resolution_method="ambiguous_module_definition",
                resolution_explanation=f"Multiple top-level definitions for '{name}' in {module_name}.",
                supporting_symbol_ids=tuple(
                    s.symbol_id for s in mod_syms[: self.limits.max_resolution_candidates]
                ),
                uncertainty_reason=f"Ambiguous: {len(mod_syms)} top-level definitions of '{name}'.",
            )

        # 3. Check module-level imports
        mod_imps = self.imports_by_scope.get((module_name, None), {}).get(name, [])
        if mod_imps:
            return self._resolve_via_imports(name, mod_imps, module_name)

        if module_name in self.wildcard_modules:
            return _ResolutionOutcome(
                callee_symbol_id=None,
                relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
                classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                resolution_method="wildcard_import_ambiguity",
                resolution_explanation=f"'{name}' not found locally; module '{module_name}' contains wildcard import(s).",
                uncertainty_reason="Unresolved identifier in module with wildcard import(s).",
            )

        return _ResolutionOutcome(
            callee_symbol_id=None,
            relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
            classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
            resolution_method="unresolved_name",
            resolution_explanation=f"Identifier '{name}' could not be statically resolved in '{module_name}'.",
            uncertainty_reason=f"Builtin, dynamic binding, or undefined identifier '{name}'.",
        )

    def _resolve_via_imports(
        self,
        name: str,
        imps: list[IndexedImport],
        source_module: str,
    ) -> _ResolutionOutcome:
        imp = imps[-1]
        if imp.resolution_status == "UNRESOLVED_RELATIVE":
            return _ResolutionOutcome(
                callee_symbol_id=None,
                relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
                classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                resolution_method="unresolved_relative_import",
                resolution_explanation=f"Relative import for '{name}' could not be resolved.",
                supporting_import_ids=(imp.import_id,),
                uncertainty_reason="Unresolved relative import.",
            )

        target_mod, suffix_note = self._resolve_import_module(imp)
        if target_mod is None:
            return _ResolutionOutcome(
                callee_symbol_id=None,
                relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
                classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                resolution_method="external_import",
                resolution_explanation=f"'{name}' is imported from external module '{imp.raw_module}'.",
                supporting_import_ids=(imp.import_id,),
                uncertainty_reason="External module outside indexed codebase.",
            )

        target_name = imp.imported_name if imp.is_from_import else name
        syms, extra_imps, note = self._resolve_symbol_in_module(target_mod, target_name)
        if len(syms) == 1:
            target = syms[0]
            rel_kind = (
                CallRelationshipKind.CONSTRUCTOR_CALL
                if target.kind == SymbolKind.CLASS
                else CallRelationshipKind.IMPORTED_CALL
            )
            return _ResolutionOutcome(
                callee_symbol_id=target.symbol_id,
                relationship_kind=rel_kind,
                classification=ResolutionClassification.INFERRED_STRUCTURAL,
                resolution_method="import_alias",
                resolution_explanation=(
                    f"Resolved imported '{name}' from '{source_module}' to "
                    f"'{target.module_name}.{target.qualified_name}'{suffix_note or note}."
                ),
                supporting_import_ids=tuple([imp.import_id, *extra_imps]),
                supporting_symbol_ids=(target.symbol_id,),
            )

        return _ResolutionOutcome(
            callee_symbol_id=None,
            relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
            classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
            resolution_method="unresolved_imported_symbol",
            resolution_explanation=(
                f"Imported symbol '{target_name}' was not found in indexed module '{target_mod}'."
            ),
            supporting_import_ids=(imp.import_id,),
            uncertainty_reason=f"Target symbol '{target_name}' missing or ambiguous in '{target_mod}'.",
        )

    def resolve_class_member(
        self,
        class_sym: IndexedSymbol,
        member_name: str,
        *,
        method_kind: CallRelationshipKind,
        resolution_method: str,
        supporting_import_ids: tuple[str, ...] = (),
    ) -> _ResolutionOutcome:
        """Resolve ``member_name`` on ``class_sym`` (with single-step indexed base fallback)."""
        members = self.children_by_parent.get(class_sym.symbol_id, {}).get(member_name, [])
        if len(members) == 1:
            target = members[0]
            return _ResolutionOutcome(
                callee_symbol_id=target.symbol_id,
                relationship_kind=method_kind,
                classification=ResolutionClassification.INFERRED_STRUCTURAL,
                resolution_method=resolution_method,
                resolution_explanation=(
                    f"Resolved '{member_name}' on class '{class_sym.qualified_name}' "
                    f"to '{target.qualified_name}'."
                ),
                supporting_import_ids=supporting_import_ids,
                supporting_symbol_ids=(class_sym.symbol_id, target.symbol_id),
            )
        if len(members) > 1:
            return _ResolutionOutcome(
                callee_symbol_id=None,
                relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
                classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                resolution_method="ambiguous_class_member",
                resolution_explanation=f"Multiple definitions of '{member_name}' on '{class_sym.qualified_name}'.",
                supporting_symbol_ids=tuple(
                    m.symbol_id for m in members[: self.limits.max_resolution_candidates]
                ),
                uncertainty_reason="Ambiguous conditional method definition.",
            )

        return _ResolutionOutcome(
            callee_symbol_id=None,
            relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
            classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
            resolution_method="unresolved_class_member",
            resolution_explanation=(
                f"Member '{member_name}' not found directly on class '{class_sym.qualified_name}'."
            ),
            supporting_symbol_ids=(class_sym.symbol_id,),
            uncertainty_reason=f"Method '{member_name}' not defined on '{class_sym.qualified_name}' (may be inherited externally).",
        )

    def resolve_module_attribute(
        self,
        module_alias: str,
        attr_chain: list[str],
        *,
        source_module: str,
        scope_chain: tuple[str, ...],
    ) -> _ResolutionOutcome | None:
        """Resolve ``module_alias.attr`` or ``pkg.sub.fn`` via imports in scope."""
        imp: IndexedImport | None = None
        for scope_id in reversed(scope_chain):
            hits = self.imports_by_scope.get((source_module, scope_id), {}).get(module_alias, [])
            if hits:
                imp = hits[-1]
                break
        if imp is None:
            hits = self.imports_by_scope.get((source_module, None), {}).get(module_alias, [])
            if hits:
                imp = hits[-1]
        if imp is None:
            return None

        target_mod, suffix_note = self._resolve_import_module(imp)
        if target_mod is None:
            return _ResolutionOutcome(
                callee_symbol_id=None,
                relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
                classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                resolution_method="external_module_attribute",
                resolution_explanation=(
                    f"Attribute '{'.'.join(attr_chain)}' called on external import '{module_alias}'."
                ),
                supporting_import_ids=(imp.import_id,),
                uncertainty_reason="External module outside indexed codebase.",
            )

        # Support `import pkg.sub` -> `pkg.sub.fn()` or `from pkg import sub` -> `sub.fn()`
        if not imp.is_from_import and imp.asname_or_raw_parts_needed() if False else False:
            pass

        if len(attr_chain) == 1:
            attr = attr_chain[0]
            syms, extra_imps, note = self._resolve_symbol_in_module(target_mod, attr)
            if len(syms) == 1:
                target = syms[0]
                rel_kind = (
                    CallRelationshipKind.CONSTRUCTOR_CALL
                    if target.kind == SymbolKind.CLASS
                    else CallRelationshipKind.MODULE_QUALIFIED_CALL
                )
                return _ResolutionOutcome(
                    callee_symbol_id=target.symbol_id,
                    relationship_kind=rel_kind,
                    classification=ResolutionClassification.INFERRED_STRUCTURAL,
                    resolution_method="module_attribute",
                    resolution_explanation=(
                        f"Resolved '{module_alias}.{attr}' to '{target.module_name}.{target.qualified_name}'"
                        f"{suffix_note or note}."
                    ),
                    supporting_import_ids=tuple([imp.import_id, *extra_imps]),
                    supporting_symbol_ids=(target.symbol_id,),
                )
        elif len(attr_chain) == 2:
            # e.g., mod.ClassName.method()
            cls_name, meth_name = attr_chain
            syms, extra_imps, _ = self._resolve_symbol_in_module(target_mod, cls_name)
            if len(syms) == 1 and syms[0].kind == SymbolKind.CLASS:
                return self.resolve_class_member(
                    syms[0],
                    meth_name,
                    method_kind=CallRelationshipKind.CLASS_OR_STATIC_METHOD_CALL,
                    resolution_method="module_class_attribute_method",
                    supporting_import_ids=tuple([imp.import_id, *extra_imps]),
                )

        # Check full dotted path as submodule if `import pkg` -> `pkg.sub.fn()`
        for split_idx in range(len(attr_chain)):
            candidate_mod = ".".join([target_mod, *attr_chain[: split_idx + 1]])
            if candidate_mod in self.module_by_name and split_idx + 1 < len(attr_chain):
                rem = attr_chain[split_idx + 1 :]
                if len(rem) == 1:
                    syms, extra_imps, _ = self._resolve_symbol_in_module(candidate_mod, rem[0])
                    if len(syms) == 1:
                        target = syms[0]
                        return _ResolutionOutcome(
                            callee_symbol_id=target.symbol_id,
                            relationship_kind=CallRelationshipKind.MODULE_QUALIFIED_CALL,
                            classification=ResolutionClassification.INFERRED_STRUCTURAL,
                            resolution_method="package_submodule_attribute",
                            resolution_explanation=(
                                f"Resolved '{module_alias}.{'.'.join(attr_chain)}' to "
                                f"'{target.module_name}.{target.qualified_name}'."
                            ),
                            supporting_import_ids=tuple([imp.import_id, *extra_imps]),
                            supporting_symbol_ids=(target.symbol_id,),
                        )

        return _ResolutionOutcome(
            callee_symbol_id=None,
            relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
            classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
            resolution_method="unresolved_module_attribute",
            resolution_explanation=(
                f"Could not resolve '{module_alias}.{'.'.join(attr_chain)}' in '{target_mod}'."
            ),
            supporting_import_ids=(imp.import_id,),
            uncertainty_reason="Target attribute not found in indexed module.",
        )


class _ModuleCallExtractor:
    """Extracts call sites and conservative local instance-type bindings per module."""

    def __init__(
        self,
        *,
        scanned: ScannedFile,
        indexed_module: IndexedModule,
        tree: ast.Module,
        resolver: _SymbolResolver,
        scanner_limits: ScannerLimits,
        graph_limits: CallGraphLimits,
        edge_budget_remaining: int,
        diagnostic_budget_remaining: int,
    ) -> None:
        self.scanned = scanned
        self.indexed_module = indexed_module
        self.module_name = indexed_module.module_name
        self.tree = tree
        self.source_lines = scanned.source_text.splitlines(keepends=True)
        self.resolver = resolver
        self.scanner_limits = scanner_limits
        self.graph_limits = graph_limits

        self.edge_budget_remaining = edge_budget_remaining
        self.diagnostic_budget_remaining = diagnostic_budget_remaining
        self.call_sites_seen = 0
        self.truncated = False

        self.edges: list[CallGraphEdge] = []
        self.diagnostics: list[CallGraphDiagnostic] = []

        # Map (line_start, char_col_start, name) -> IndexedSymbol for this module
        self._sym_lookup: dict[tuple[int, int, str], IndexedSymbol] = {
            (s.location.line_start, s.location.char_col_start, s.name): s
            for s in resolver.index.symbols
            if s.module_name == self.module_name
        }

    def _loc(self, node: ast.AST) -> CodeLocation:
        return make_code_location(
            self.scanned.file_record,
            self.source_lines,
            node,
            max_excerpt_chars=self.scanner_limits.max_excerpt_chars,
        )

    def _add_diag(self, severity: ScanIssueSeverity, code: str, message: str, line: int | None) -> None:
        if self.diagnostic_budget_remaining <= 0:
            self.truncated = True
            return
        self.diagnostic_budget_remaining -= 1
        self.diagnostics.append(
            CallGraphDiagnostic(
                diagnostic_id=f"cgdiag:{self.scanned.file_record.relative_path}:{code}:{line or 0}:{len(self.diagnostics)}",
                severity=severity,
                code=code,
                message=message,
                relative_path=self.scanned.file_record.relative_path,
                line=line,
            )
        )

    def _add_edge(
        self,
        *,
        caller_symbol_id: str,
        outcome: _ResolutionOutcome,
        call_expr: str,
        call_site: CodeLocation,
    ) -> None:
        if self.edge_budget_remaining <= 0:
            self.truncated = True
            return
        self.edge_budget_remaining -= 1
        edge_id = (
            f"edge:{caller_symbol_id}:{outcome.relationship_kind.value}:"
            f"{call_site.line_start}:{call_site.char_col_start}:"
            f"{outcome.callee_symbol_id or 'unresolved'}:{len(self.edges)}"
        )
        self.edges.append(
            CallGraphEdge(
                edge_id=edge_id,
                caller_symbol_id=caller_symbol_id,
                callee_symbol_id=outcome.callee_symbol_id,
                relationship_kind=outcome.relationship_kind,
                classification=outcome.classification,
                call_expression=call_expr,
                source_module=self.module_name,
                call_site=call_site,
                resolution_method=outcome.resolution_method,
                resolution_explanation=outcome.resolution_explanation,
                supporting_import_ids=outcome.supporting_import_ids,
                supporting_symbol_ids=outcome.supporting_symbol_ids,
                uncertainty_reason=outcome.uncertainty_reason,
                origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
            )
        )

    def extract(self) -> None:
        self._walk_stmts(
            self.tree.body,
            scope_chain=(),
            enclosing_class=None,
            instance_env_stack=[{}],
        )

    def _lookup_ast_symbol(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> IndexedSymbol | None:
        loc = self._loc(node)
        return self._sym_lookup.get((loc.line_start, loc.char_col_start, node.name))

    def _resolve_type_name(
        self,
        type_name: str,
        *,
        scope_chain: tuple[str, ...],
    ) -> IndexedSymbol | None:
        outcome = self.resolver.resolve_name_in_scope(
            type_name,
            module_name=self.module_name,
            scope_chain=scope_chain,
        )
        if outcome.callee_symbol_id is not None:
            sym = self.resolver.symbol_by_id.get(outcome.callee_symbol_id)
            if sym is not None and sym.kind == SymbolKind.CLASS:
                return sym
        return None

    def _lookup_instance_type(
        self,
        var_name: str,
        instance_env_stack: list[dict[str, tuple[IndexedSymbol, str]]],
    ) -> tuple[IndexedSymbol, str] | None:
        for env in reversed(instance_env_stack):
            if var_name in env:
                return env[var_name]
        return None

    def _record_instance_assignment(
        self,
        stmt: ast.Assign | ast.AnnAssign,
        *,
        scope_chain: tuple[str, ...],
        instance_env_stack: list[dict[str, tuple[IndexedSymbol, str]]],
    ) -> None:
        # 1. Parameter/variable annotation `x: MyClass`
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            ann_name = _dotted_expr(stmt.annotation)
            if ann_name and "." not in ann_name and ann_name != "Any":
                cls_sym = self._resolve_type_name(ann_name, scope_chain=scope_chain)
                if cls_sym is not None:
                    instance_env_stack[-1][stmt.target.id] = (cls_sym, "variable_type_annotation")
                    return

        # 2. Constructor assignment `x = MyClass(...)`
        val = stmt.value
        if isinstance(val, ast.Call):
            ctor_name = _dotted_expr(val.func)
            if ctor_name and "." not in ctor_name:
                cls_sym = self._resolve_type_name(ctor_name, scope_chain=scope_chain)
                if cls_sym is not None:
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    for tgt in targets:
                        if isinstance(tgt, ast.Name):
                            instance_env_stack[-1][tgt.id] = (cls_sym, "local_constructor_assignment")

    def _walk_stmts(
        self,
        stmts: list[ast.stmt],
        *,
        scope_chain: tuple[str, ...],
        enclosing_class: IndexedSymbol | None,
        instance_env_stack: list[dict[str, tuple[IndexedSymbol, str]]],
    ) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sym = self._lookup_ast_symbol(stmt)
                if sym is None:
                    continue
                new_env: dict[str, tuple[IndexedSymbol, str]] = {}
                for param in sym.parameters:
                    if param.annotation and param.annotation != "Any" and "[" not in param.annotation:
                        cls_sym = self._resolve_type_name(param.annotation, scope_chain=scope_chain)
                        if cls_sym is not None:
                            new_env[param.name] = (cls_sym, "parameter_type_annotation")
                instance_env_stack.append(new_env)
                try:
                    self._walk_stmts(
                        stmt.body,
                        scope_chain=(*scope_chain, sym.symbol_id),
                        enclosing_class=enclosing_class,
                        instance_env_stack=instance_env_stack,
                    )
                finally:
                    instance_env_stack.pop()
            elif isinstance(stmt, ast.ClassDef):
                cls_sym = self._lookup_ast_symbol(stmt)
                if cls_sym is None:
                    continue
                instance_env_stack.append({})
                try:
                    self._walk_stmts(
                        stmt.body,
                        scope_chain=(*scope_chain, cls_sym.symbol_id),
                        enclosing_class=cls_sym,
                        instance_env_stack=instance_env_stack,
                    )
                finally:
                    instance_env_stack.pop()
            else:
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    self._record_instance_assignment(
                        stmt,
                        scope_chain=scope_chain,
                        instance_env_stack=instance_env_stack,
                    )
                if scope_chain:
                    caller_sym = self.resolver.symbol_by_id.get(scope_chain[-1])
                    if caller_sym is not None and caller_sym.kind != SymbolKind.CLASS:
                        self._extract_calls_from_stmt(
                            stmt,
                            caller_sym=caller_sym,
                            scope_chain=scope_chain,
                            enclosing_class=enclosing_class,
                            instance_env_stack=instance_env_stack,
                        )
                # Descend into nested control-flow statements for nested defs & assignments
                self._walk_control_flow_children(
                    stmt,
                    scope_chain=scope_chain,
                    enclosing_class=enclosing_class,
                    instance_env_stack=instance_env_stack,
                )

    def _walk_control_flow_children(
        self,
        stmt: ast.stmt,
        *,
        scope_chain: tuple[str, ...],
        enclosing_class: IndexedSymbol | None,
        instance_env_stack: list[dict[str, tuple[IndexedSymbol, str]]],
    ) -> None:
        if isinstance(stmt, ast.If):
            self._walk_stmts(stmt.body, scope_chain=scope_chain, enclosing_class=enclosing_class, instance_env_stack=instance_env_stack)
            self._walk_stmts(stmt.orelse, scope_chain=scope_chain, enclosing_class=enclosing_class, instance_env_stack=instance_env_stack)
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            self._walk_stmts(stmt.body, scope_chain=scope_chain, enclosing_class=enclosing_class, instance_env_stack=instance_env_stack)
            self._walk_stmts(stmt.orelse, scope_chain=scope_chain, enclosing_class=enclosing_class, instance_env_stack=instance_env_stack)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            self._walk_stmts(stmt.body, scope_chain=scope_chain, enclosing_class=enclosing_class, instance_env_stack=instance_env_stack)
        elif isinstance(stmt, ast.Try):
            self._walk_stmts(stmt.body, scope_chain=scope_chain, enclosing_class=enclosing_class, instance_env_stack=instance_env_stack)
            self._walk_stmts(stmt.orelse, scope_chain=scope_chain, enclosing_class=enclosing_class, instance_env_stack=instance_env_stack)
            self._walk_stmts(stmt.finalbody, scope_chain=scope_chain, enclosing_class=enclosing_class, instance_env_stack=instance_env_stack)
            for handler in stmt.handlers:
                self._walk_stmts(handler.body, scope_chain=scope_chain, enclosing_class=enclosing_class, instance_env_stack=instance_env_stack)
        elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
            for case in stmt.cases:
                self._walk_stmts(case.body, scope_chain=scope_chain, enclosing_class=enclosing_class, instance_env_stack=instance_env_stack)

    def _extract_calls_from_stmt(
        self,
        stmt: ast.stmt,
        *,
        caller_sym: IndexedSymbol,
        scope_chain: tuple[str, ...],
        enclosing_class: IndexedSymbol | None,
        instance_env_stack: list[dict[str, tuple[IndexedSymbol, str]]],
    ) -> None:
        # Walk expressions inside this statement iteratively without entering nested FunctionDef/ClassDef
        stack: list[ast.AST] = list(ast.iter_child_nodes(stmt))
        # For compound statements, inspect only header expressions (test/iter/items), not sub-blocks
        if isinstance(stmt, ast.If):
            stack = [stmt.test]
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            stack = [stmt.iter, stmt.target]
        elif isinstance(stmt, ast.While):
            stack = [stmt.test]
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            stack = [item.context_expr for item in stmt.items]
        elif isinstance(stmt, ast.Try):
            stack = []
        elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
            stack = [stmt.subject]

        calls: list[ast.Call] = []
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(node, ast.Call):
                calls.append(node)
            for child in ast.iter_child_nodes(node):
                stack.append(child)

        # Deterministic source order
        calls.sort(key=lambda c: (getattr(c, "lineno", 0), getattr(c, "col_offset", 0)))
        for call in calls:
            if self.call_sites_seen >= self.graph_limits.max_call_sites_per_module:
                self.truncated = True
                self._add_diag(
                    ScanIssueSeverity.WARNING,
                    "CALL_SITE_LIMIT_EXCEEDED",
                    f"Call site limit ({self.graph_limits.max_call_sites_per_module}) reached in {self.module_name}.",
                    getattr(call, "lineno", None),
                )
                return
            self.call_sites_seen += 1
            call_expr = format_ast_expr(call, max_chars=self.scanner_limits.max_format_chars)
            call_site = self._loc(call)
            outcome = self._resolve_call(
                call,
                caller_sym=caller_sym,
                scope_chain=scope_chain,
                enclosing_class=enclosing_class,
                instance_env_stack=instance_env_stack,
            )
            self._add_edge(
                caller_symbol_id=caller_sym.symbol_id,
                outcome=outcome,
                call_expr=call_expr,
                call_site=call_site,
            )

    def _resolve_call(
        self,
        call: ast.Call,
        *,
        caller_sym: IndexedSymbol,
        scope_chain: tuple[str, ...],
        enclosing_class: IndexedSymbol | None,
        instance_env_stack: list[dict[str, tuple[IndexedSymbol, str]]],
    ) -> _ResolutionOutcome:
        func = call.func

        # 1. Dynamic subscript or non-name/non-attribute calls (e.g. globals()[k](), factory()())
        if not isinstance(func, (ast.Name, ast.Attribute)):
            return _ResolutionOutcome(
                callee_symbol_id=None,
                relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
                classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                resolution_method="dynamic_callable_expression",
                resolution_explanation=f"Callable expression '{format_ast_expr(func, max_chars=80)}' is computed dynamically.",
                uncertainty_reason="Dynamic subscript, lambda, or returned-callable invocation.",
            )

        # 2. Direct identifier calls: `foo(...)`
        if isinstance(func, ast.Name):
            if func.id in _DYNAMIC_CALL_NAMES:
                return _ResolutionOutcome(
                    callee_symbol_id=None,
                    relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
                    classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                    resolution_method="dynamic_builtin",
                    resolution_explanation=f"Dynamic dispatch builtin '{func.id}(...)' cannot be statically resolved.",
                    uncertainty_reason=f"Dynamic builtin '{func.id}'.",
                )
            return self.resolver.resolve_name_in_scope(
                func.id,
                module_name=self.module_name,
                scope_chain=scope_chain,
            )

        # 3. Attribute calls: `obj.method(...)` or `pkg.mod.fn(...)`
        dotted = _dotted_expr(func)
        if dotted is None:
            return _ResolutionOutcome(
                callee_symbol_id=None,
                relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
                classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                resolution_method="dynamic_receiver_expression",
                resolution_explanation="Receiver expression is computed dynamically.",
                uncertainty_reason="Non-static attribute receiver.",
            )

        parts = dotted.split(".")
        root_name = parts[0]
        attr_chain = parts[1:]

        # 3a. `self.method()` / `cls.method()` inside a class method
        if len(attr_chain) == 1 and enclosing_class is not None:
            if root_name == "self" and not caller_sym.is_staticmethod and not caller_sym.is_classmethod:
                return self.resolver.resolve_class_member(
                    enclosing_class,
                    attr_chain[0],
                    method_kind=CallRelationshipKind.METHOD_CALL,
                    resolution_method="self_method",
                )
            if root_name == "cls" and caller_sym.is_classmethod:
                return self.resolver.resolve_class_member(
                    enclosing_class,
                    attr_chain[0],
                    method_kind=CallRelationshipKind.CLASS_OR_STATIC_METHOD_CALL,
                    resolution_method="cls_method",
                )

        # 3b. `ClassName.method()` (staticmethod / classmethod)
        if len(attr_chain) == 1:
            cls_sym = self._resolve_type_name(root_name, scope_chain=scope_chain)
            if cls_sym is not None:
                return self.resolver.resolve_class_member(
                    cls_sym,
                    attr_chain[0],
                    method_kind=CallRelationshipKind.CLASS_OR_STATIC_METHOD_CALL,
                    resolution_method="class_attribute_method",
                )

        # 3c. `instance.method()` where `instance` has local constructor or type annotation
        if len(attr_chain) == 1:
            inst_info = self._lookup_instance_type(root_name, instance_env_stack)
            if inst_info is not None:
                cls_sym, infer_reason = inst_info
                return self.resolver.resolve_class_member(
                    cls_sym,
                    attr_chain[0],
                    method_kind=CallRelationshipKind.METHOD_CALL,
                    resolution_method=infer_reason,
                )

        # 3d. `module.func()` / `pkg.sub.func()`
        mod_outcome = self.resolver.resolve_module_attribute(
            root_name,
            attr_chain,
            source_module=self.module_name,
            scope_chain=scope_chain,
        )
        if mod_outcome is not None:
            return mod_outcome

        return _ResolutionOutcome(
            callee_symbol_id=None,
            relationship_kind=CallRelationshipKind.DYNAMIC_CALL,
            classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
            resolution_method="unknown_receiver_type",
            resolution_explanation=f"Receiver '{root_name}' has no reliable static type for '{dotted}'.",
            uncertainty_reason=f"Insufficient static type information for receiver '{root_name}'.",
        )


def build_call_graph(
    index: CodebaseIndex,
    root_path: str | Path,
    *,
    limits: ScannerLimits | None = None,
    graph_limits: CallGraphLimits | None = None,
) -> CallGraph:
    """Build a deterministic, bounded ``CallGraph`` from ``index`` and ``root_path``."""
    if not isinstance(index, CodebaseIndex):
        raise ValueError("index must be a CodebaseIndex instance.")

    active_scanner_limits = limits if limits is not None else ScannerLimits()
    if not isinstance(active_scanner_limits, ScannerLimits):
        raise ValueError("limits must be a ScannerLimits instance.")

    active_graph_limits = graph_limits if graph_limits is not None else CallGraphLimits()
    if not isinstance(active_graph_limits, CallGraphLimits):
        raise ValueError("graph_limits must be a CallGraphLimits instance.")

    scan_res = scan_project(root_path, limits=active_scanner_limits)
    truncated = index.truncated or scan_res.truncated
    is_complete = scan_res.snapshot_consistent and not truncated

    resolver = _SymbolResolver(index, active_graph_limits)

    # Nodes from indexed symbols (bounded by max_nodes)
    nodes: list[CallGraphNode] = []
    for sym in index.symbols:
        if len(nodes) >= active_graph_limits.max_nodes:
            truncated = True
            is_complete = False
            break
        nodes.append(
            CallGraphNode(
                symbol_id=sym.symbol_id,
                module_name=sym.module_name,
                qualified_name=sym.qualified_name,
                kind=sym.kind,
                relative_path=sym.location.relative_path,
                location=sym.location,
            )
        )

    included_node_ids = frozenset(n.symbol_id for n in nodes)
    edges: list[CallGraphEdge] = []
    diagnostics: list[CallGraphDiagnostic] = []
    edge_budget = active_graph_limits.max_edges
    diag_budget = active_graph_limits.max_diagnostics
    total_call_sites = 0

    if len(index.symbols) > active_graph_limits.max_nodes and diag_budget > 0:
        diag_budget -= 1
        diagnostics.append(
            CallGraphDiagnostic(
                diagnostic_id=f"cgdiag::NODE_LIMIT_EXCEEDED:{len(diagnostics)}",
                severity=ScanIssueSeverity.WARNING,
                code="NODE_LIMIT_EXCEEDED",
                message=f"CallGraph node limit ({active_graph_limits.max_nodes}) reached.",
                relative_path="",
                line=None,
            )
        )

    scanned_by_path: dict[str, ScannedFile] = {
        sf.file_record.relative_path: sf for sf in scan_res.scanned_files
    }

    for mod in index.modules:
        if mod.parse_status != "PARSED":
            is_complete = False
            continue
        sf = scanned_by_path.get(mod.relative_path)
        if sf is None or sf.file_record.file_sha256 != mod.file_sha256:
            is_complete = False
            if diag_budget > 0:
                diag_budget -= 1
                diagnostics.append(
                    CallGraphDiagnostic(
                        diagnostic_id=f"cgdiag:{mod.relative_path}:SNAPSHOT_MISMATCH:{len(diagnostics)}",
                        severity=ScanIssueSeverity.WARNING,
                        code="SNAPSHOT_MISMATCH",
                        message=f"File '{mod.relative_path}' changed or missing since CodebaseIndex was built.",
                        relative_path=mod.relative_path,
                        line=None,
                    )
                )
            continue

        try:
            tree = ast.parse(sf.source_text, filename=mod.relative_path, type_comments=False)
        except (SyntaxError, RecursionError, ValueError) as exc:
            is_complete = False
            if diag_budget > 0:
                diag_budget -= 1
                diagnostics.append(
                    CallGraphDiagnostic(
                        diagnostic_id=f"cgdiag:{mod.relative_path}:PARSE_ERROR:{len(diagnostics)}",
                        severity=ScanIssueSeverity.ERROR,
                        code="PARSE_ERROR",
                        message=f"Failed to parse '{mod.relative_path}': {exc}",
                        relative_path=mod.relative_path,
                        line=getattr(exc, "lineno", None),
                    )
                )
            continue

        extractor = _ModuleCallExtractor(
            scanned=sf,
            indexed_module=mod,
            tree=tree,
            resolver=resolver,
            scanner_limits=active_scanner_limits,
            graph_limits=active_graph_limits,
            edge_budget_remaining=edge_budget,
            diagnostic_budget_remaining=diag_budget,
        )
        extractor.extract()
        edge_budget = extractor.edge_budget_remaining
        diag_budget = extractor.diagnostic_budget_remaining
        total_call_sites += extractor.call_sites_seen
        if extractor.truncated:
            truncated = True
            is_complete = False
        edges.extend(extractor.edges)
        diagnostics.extend(extractor.diagnostics)

    # Add framework-mediated relationships (Depends, factory routes, router mounts)
    for di in index.dependency_injections:
        if edge_budget <= 0:
            truncated = True
            is_complete = False
            break
        handler_sym = resolver.symbol_by_id.get(di.handler_symbol_id)
        if handler_sym is None:
            continue
        scope_chain = (
            (handler_sym.parent_symbol_id, handler_sym.symbol_id)
            if handler_sym.parent_symbol_id
            else (handler_sym.symbol_id,)
        )
        if "." in di.dependency_target:
            parts = di.dependency_target.split(".")
            outcome = resolver.resolve_module_attribute(
                parts[0],
                parts[1:],
                source_module=di.module_name,
                scope_chain=scope_chain,
            ) or _ResolutionOutcome(
                callee_symbol_id=None,
                relationship_kind=CallRelationshipKind.DEPENDENCY_INJECTION,
                classification=ResolutionClassification.UNRESOLVED_DYNAMIC,
                resolution_method="fastapi_depends_unresolved",
                resolution_explanation=f"Depends({di.dependency_target}) could not be statically resolved.",
                uncertainty_reason="Unresolved dependency provider attribute.",
            )
        else:
            outcome = resolver.resolve_name_in_scope(
                di.dependency_target,
                module_name=di.module_name,
                scope_chain=scope_chain,
            )

        di_outcome = _ResolutionOutcome(
            callee_symbol_id=outcome.callee_symbol_id,
            relationship_kind=CallRelationshipKind.DEPENDENCY_INJECTION,
            classification=outcome.classification,
            resolution_method=f"fastapi_depends:{outcome.resolution_method}",
            resolution_explanation=(
                f"FastAPI Depends({di.dependency_target}) on parameter '{di.parameter_name}': "
                f"{outcome.resolution_explanation}"
            ),
            supporting_import_ids=outcome.supporting_import_ids,
            supporting_symbol_ids=outcome.supporting_symbol_ids,
            uncertainty_reason=outcome.uncertainty_reason,
        )
        edge_budget -= 1
        edges.append(
            CallGraphEdge(
                edge_id=(
                    f"edge:{di.handler_symbol_id}:dependency_injection:"
                    f"{di.location.line_start}:{di.location.char_col_start}:"
                    f"{di_outcome.callee_symbol_id or 'unresolved'}:{len(edges)}"
                ),
                caller_symbol_id=di.handler_symbol_id,
                callee_symbol_id=di_outcome.callee_symbol_id,
                relationship_kind=CallRelationshipKind.DEPENDENCY_INJECTION,
                classification=di_outcome.classification,
                call_expression=f"Depends({di.dependency_target})",
                source_module=di.module_name,
                call_site=di.location,
                resolution_method=di_outcome.resolution_method,
                resolution_explanation=di_outcome.resolution_explanation,
                supporting_import_ids=di_outcome.supporting_import_ids,
                supporting_symbol_ids=di_outcome.supporting_symbol_ids,
                uncertainty_reason=di_outcome.uncertainty_reason,
                origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
            )
        )

    for rt in index.routes:
        if rt.scope_symbol_id is None or rt.scope_symbol_id not in included_node_ids:
            continue
        if edge_budget <= 0:
            truncated = True
            is_complete = False
            break
        edge_budget -= 1
        edges.append(
            CallGraphEdge(
                edge_id=(
                    f"edge:{rt.scope_symbol_id}:framework_route_binding:"
                    f"{rt.location.line_start}:{rt.location.char_col_start}:"
                    f"{rt.handler_symbol_id}:{len(edges)}"
                ),
                caller_symbol_id=rt.scope_symbol_id,
                callee_symbol_id=rt.handler_symbol_id,
                relationship_kind=CallRelationshipKind.FRAMEWORK_ROUTE_BINDING,
                classification=ResolutionClassification.INFERRED_STRUCTURAL,
                call_expression=f"{rt.http_method} {rt.path}",
                source_module=rt.module_name,
                call_site=rt.location,
                resolution_method="factory_route_decorator",
                resolution_explanation=(
                    f"Factory scope registers {rt.framework.value} route {rt.http_method} '{rt.path}' "
                    f"bound to handler '{rt.handler_qualified_name}'."
                ),
                supporting_symbol_ids=(rt.scope_symbol_id, rt.handler_symbol_id),
                origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
            )
        )

    for reg in index.router_registrations:
        if reg.scope_symbol_id is None or reg.scope_symbol_id not in included_node_ids:
            continue
        if edge_budget <= 0:
            truncated = True
            is_complete = False
            break
        edge_budget -= 1
        edges.append(
            CallGraphEdge(
                edge_id=(
                    f"edge:{reg.scope_symbol_id}:router_registration:"
                    f"{reg.location.line_start}:{reg.location.char_col_start}:{len(edges)}"
                ),
                caller_symbol_id=reg.scope_symbol_id,
                callee_symbol_id=None,
                relationship_kind=CallRelationshipKind.ROUTER_REGISTRATION,
                classification=ResolutionClassification.INFERRED_STRUCTURAL,
                call_expression=f"{reg.parent_receiver}.mount({reg.child_receiver}, prefix={reg.prefix!r})",
                source_module=reg.module_name,
                call_site=reg.location,
                resolution_method="framework_router_registration",
                resolution_explanation=(
                    f"{reg.framework.value} receiver '{reg.parent_receiver}' mounts "
                    f"'{reg.child_receiver}' with prefix '{reg.prefix}'."
                ),
                supporting_symbol_ids=(reg.scope_symbol_id,),
                origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
            )
        )

    # Deterministic sorting
    nodes.sort(
        key=lambda n: (n.relative_path, n.location.line_start, n.location.char_col_start, n.qualified_name)
    )
    edges.sort(
        key=lambda e: (
            e.call_site.relative_path,
            e.call_site.line_start,
            e.call_site.char_col_start,
            e.relationship_kind.value,
            e.caller_symbol_id,
            e.callee_symbol_id or "",
        )
    )
    diagnostics.sort(key=lambda d: (d.relative_path, d.line or 0, d.code, d.message))

    framework_kinds = {
        CallRelationshipKind.DEPENDENCY_INJECTION,
        CallRelationshipKind.FRAMEWORK_ROUTE_BINDING,
        CallRelationshipKind.ROUTER_REGISTRATION,
    }
    resolved_count = sum(
        1 for e in edges if e.classification == ResolutionClassification.INFERRED_STRUCTURAL
    )
    unresolved_count = sum(
        1 for e in edges if e.classification == ResolutionClassification.UNRESOLVED_DYNAMIC
    )
    framework_count = sum(1 for e in edges if e.relationship_kind in framework_kinds)

    preliminary = _to_json_compatible(
        {
            "graph_version": CALL_GRAPH_VERSION,
            "index_sha256": index.index_sha256,
            "limits": active_graph_limits,
            "nodes": tuple(nodes),
            "edges": tuple(edges),
            "diagnostics": tuple(diagnostics),
            "total_call_sites": total_call_sites,
            "resolved_edge_count": resolved_count,
            "unresolved_edge_count": unresolved_count,
            "framework_edge_count": framework_count,
            "is_complete": is_complete,
            "truncated": truncated,
        }
    )
    graph_sha256 = _compute_graph_sha256(preliminary)

    return CallGraph(
        graph_version=CALL_GRAPH_VERSION,
        index_sha256=index.index_sha256,
        limits=active_graph_limits,
        nodes=tuple(nodes),
        edges=tuple(edges),
        diagnostics=tuple(diagnostics),
        total_call_sites=total_call_sites,
        resolved_edge_count=resolved_count,
        unresolved_edge_count=unresolved_count,
        framework_edge_count=framework_count,
        is_complete=is_complete,
        truncated=truncated,
        graph_sha256=graph_sha256,
    )
