"""Deterministic, bounded static data-flow and dependency tracing (M10.4).

Builds a provenance-preserving ``DataFlowGraph`` on top of ``CodebaseIndex``
(M10.2) and ``CallGraph`` (M10.3) without importing or executing candidate code.

All findings are advisory static structural relationships; M4 remains the sole
authority for verification verdicts.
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
from featureguard.code_intel.call_graph import (
    CallGraph,
    CallGraphEdge,
    CallRelationshipKind,
    ResolutionClassification,
)
from featureguard.code_intel.config import DataFlowLimits, ScannerLimits
from featureguard.code_intel.index import (
    CodebaseIndex,
    IndexedModule,
    IndexedRoute,
    IndexedSchema,
    IndexedSymbol,
)
from featureguard.code_intel.models import (
    CodeLocation,
    EvidenceOrigin,
    ScanIssueSeverity,
    SymbolKind,
)
from featureguard.code_intel.scanner import ScannedFile, scan_project

DATA_FLOW_VERSION = "1.0"

_COLLECTION_READ_METHODS = frozenset({"get", "keys", "values", "items", "copy", "count", "index"})
_COLLECTION_MUTATE_METHODS = frozenset(
    {
        "pop",
        "popitem",
        "clear",
        "setdefault",
        "update",
        "append",
        "extend",
        "insert",
        "remove",
        "discard",
        "add",
        "sort",
        "reverse",
    }
)
_CALL_SITE_REL_KINDS = frozenset(
    {
        CallRelationshipKind.DIRECT_CALL,
        CallRelationshipKind.MODULE_QUALIFIED_CALL,
        CallRelationshipKind.IMPORTED_CALL,
        CallRelationshipKind.CONSTRUCTOR_CALL,
        CallRelationshipKind.METHOD_CALL,
        CallRelationshipKind.CLASS_OR_STATIC_METHOD_CALL,
        CallRelationshipKind.NESTED_CALL,
        CallRelationshipKind.DYNAMIC_CALL,
    }
)


class DataFlowNodeKind(StrEnum):
    """Categorical kind of a value or operation node in the data-flow graph."""

    FUNCTION_PARAMETER = "function_parameter"
    LOCAL_VARIABLE = "local_variable"
    ATTRIBUTE_ACCESS = "attribute_access"
    CONSTANT = "constant"
    CALL_RESULT = "call_result"
    RETURN_VALUE = "return_value"
    CONDITION = "condition"
    VALIDATION = "validation"
    STATE_OPERATION = "state_operation"
    COLLECTION_ACCESS = "collection_access"
    EXTERNAL_INPUT = "external_input"
    UNKNOWN_VALUE = "unknown_value"


class DataFlowEdgeKind(StrEnum):
    """Directed relationship kind between two data-flow nodes."""

    ASSIGNMENT = "assignment"
    ARGUMENT_PASSING = "argument_passing"
    RETURN_PROPAGATION = "return_propagation"
    ATTRIBUTE_READ = "attribute_read"
    ATTRIBUTE_WRITE = "attribute_write"
    TRANSFORMATION = "transformation"
    VALIDATION_CHECK = "validation_check"
    CONDITION_DEPENDENCY = "condition_dependency"
    COLLECTION_READ = "collection_read"
    COLLECTION_MUTATION = "collection_mutation"
    STATE_READ = "state_read"
    STATE_MUTATION = "state_mutation"
    UNKNOWN_FLOW = "unknown_flow"


class StateEffectKind(StrEnum):
    """Conservative classification of state effects for a node."""

    NONE = "none"
    STATE_READ = "state_read"
    STATE_MUTATION = "state_mutation"
    POSSIBLE_MUTATION = "possible_mutation"
    UNKNOWN_EFFECT = "unknown_effect"


@dataclass(frozen=True)
class DataFlowNode:
    """Immutable value or operation node with source provenance."""

    node_id: str
    kind: DataFlowNodeKind
    label: str
    module_name: str
    relative_path: str
    containing_symbol_id: str
    expression: str
    location: CodeLocation
    state_effect: StateEffectKind = StateEffectKind.NONE
    supporting_symbol_ids: tuple[str, ...] = ()
    supporting_field_name: str = ""
    origin: EvidenceOrigin = EvidenceOrigin.INFERRED_RELATIONSHIP


@dataclass(frozen=True)
class DataFlowEdge:
    """Immutable directional data-flow or dependency edge with provenance."""

    edge_id: str
    source_node_id: str
    target_node_id: str
    kind: DataFlowEdgeKind
    module_name: str
    relative_path: str
    containing_symbol_id: str
    expression: str
    location: CodeLocation
    analysis_method: str
    explanation: str
    supporting_call_edge_id: str = ""
    supporting_symbol_ids: tuple[str, ...] = ()
    uncertainty_reason: str = ""
    origin: EvidenceOrigin = EvidenceOrigin.INFERRED_RELATIONSHIP


@dataclass(frozen=True)
class DataFlowDiagnostic:
    """Structured diagnostic explaining data-flow uncertainty or truncation."""

    diagnostic_id: str
    severity: ScanIssueSeverity
    code: str
    message: str
    relative_path: str
    line: int | None = None


@dataclass(frozen=True)
class DataFlowGraph:
    """Immutable, deterministic, bounded static data-flow graph (M10.4)."""

    schema_version: str
    index_sha256: str
    graph_sha256: str
    limits: DataFlowLimits
    nodes: tuple[DataFlowNode, ...]
    edges: tuple[DataFlowEdge, ...]
    diagnostics: tuple[DataFlowDiagnostic, ...]
    state_read_count: int
    state_mutation_count: int
    validation_check_count: int
    interprocedural_edge_count: int
    is_complete: bool
    truncated: bool
    data_flow_sha256: str

    def nodes_in_symbol(self, symbol_id: str) -> tuple[DataFlowNode, ...]:
        """Return all data-flow nodes contained within ``symbol_id``."""
        return tuple(n for n in self.nodes if n.containing_symbol_id == symbol_id)

    def edges_in_symbol(self, symbol_id: str) -> tuple[DataFlowEdge, ...]:
        """Return all data-flow edges contained within ``symbol_id``."""
        return tuple(e for e in self.edges if e.containing_symbol_id == symbol_id)

    def state_mutations_in_symbol(self, symbol_id: str) -> tuple[DataFlowNode, ...]:
        """Return nodes classified as ``STATE_MUTATION`` inside ``symbol_id``."""
        return tuple(
            n
            for n in self.nodes
            if n.containing_symbol_id == symbol_id and n.state_effect == StateEffectKind.STATE_MUTATION
        )

    def state_reads_in_symbol(self, symbol_id: str) -> tuple[DataFlowNode, ...]:
        """Return nodes classified as ``STATE_READ`` inside ``symbol_id``."""
        return tuple(
            n
            for n in self.nodes
            if n.containing_symbol_id == symbol_id and n.state_effect == StateEffectKind.STATE_READ
        )

    def outgoing_edges(self, node_id: str) -> tuple[DataFlowEdge, ...]:
        """Return all outgoing edges from ``node_id``."""
        return tuple(e for e in self.edges if e.source_node_id == node_id)

    def incoming_edges(self, node_id: str) -> tuple[DataFlowEdge, ...]:
        """Return all incoming edges targeting ``node_id``."""
        return tuple(e for e in self.edges if e.target_node_id == node_id)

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


def _compute_sha256(payload: dict[str, Any]) -> str:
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


def _branch_contains_exit(stmts: list[ast.stmt]) -> str:
    """Return a concise summary if a branch body raises or returns early."""
    for stmt in stmts:
        if isinstance(stmt, ast.Raise):
            if stmt.exc is not None:
                return f"raise {format_ast_expr(stmt.exc, max_chars=80)}"
            return "raise"
        if isinstance(stmt, ast.Return):
            return "return"
    return ""


@dataclass
class _PendingCallSite:
    caller_symbol_id: str
    call_edge: CallGraphEdge
    call_result_node_id: str
    arg_node_ids: list[str]
    kwarg_node_ids: dict[str, str]
    call_site: CodeLocation
    module_name: str
    relative_path: str
    expression: str


class _DataFlowBuilder:
    """Internal builder managing budgets, deterministic IDs, and graph state."""

    def __init__(
        self,
        *,
        index: CodebaseIndex,
        call_graph: CallGraph,
        scanner_limits: ScannerLimits,
        flow_limits: DataFlowLimits,
    ) -> None:
        self.index = index
        self.call_graph = call_graph
        self.scanner_limits = scanner_limits
        self.flow_limits = flow_limits

        self.nodes: list[DataFlowNode] = []
        self.edges: list[DataFlowEdge] = []
        self.diagnostics: list[DataFlowDiagnostic] = []
        self.truncated = index.truncated or call_graph.truncated
        self.is_complete = call_graph.is_complete and not self.truncated

        self.symbol_by_id: dict[str, IndexedSymbol] = {s.symbol_id: s for s in index.symbols}
        self.routes_by_handler: dict[str, list[IndexedRoute]] = {}
        for rt in index.routes:
            self.routes_by_handler.setdefault(rt.handler_symbol_id, []).append(rt)

        self.depends_params_by_handler: dict[str, set[str]] = {}
        for di in index.dependency_injections:
            self.depends_params_by_handler.setdefault(di.handler_symbol_id, set()).add(
                di.parameter_name
            )

        self.schemas_by_mod_name: dict[tuple[str, str], IndexedSchema] = {}
        self.schemas_by_name: dict[str, list[IndexedSchema]] = {}
        for sc in index.schemas:
            self.schemas_by_mod_name[(sc.module_name, sc.name)] = sc
            self.schemas_by_name.setdefault(sc.name, []).append(sc)

        # CallGraph edges indexed by (relative_path, line_start, char_col_start)
        self.call_edges_by_loc: dict[tuple[str, int, int], list[CallGraphEdge]] = {}
        for edge in call_graph.edges:
            if edge.relationship_kind in _CALL_SITE_REL_KINDS:
                key = (
                    edge.call_site.relative_path,
                    edge.call_site.line_start,
                    edge.call_site.char_col_start,
                )
                self.call_edges_by_loc.setdefault(key, []).append(edge)

        # Track per-function parameter and return nodes for inter-procedural linking
        self.param_nodes_by_symbol: dict[str, dict[str, str]] = {}
        self.return_nodes_by_symbol: dict[str, list[str]] = {}
        self.pending_calls: list[_PendingCallSite] = []

    def add_diag(
        self,
        severity: ScanIssueSeverity,
        code: str,
        message: str,
        relative_path: str,
        line: int | None = None,
    ) -> None:
        if len(self.diagnostics) >= self.flow_limits.max_diagnostics:
            self.truncated = True
            self.is_complete = False
            return
        self.diagnostics.append(
            DataFlowDiagnostic(
                diagnostic_id=f"dfdiag:{relative_path}:{code}:{line or 0}:{len(self.diagnostics)}",
                severity=severity,
                code=code,
                message=message,
                relative_path=relative_path,
                line=line,
            )
        )

    def add_node(
        self,
        *,
        kind: DataFlowNodeKind,
        label: str,
        module_name: str,
        relative_path: str,
        containing_symbol_id: str,
        expression: str,
        location: CodeLocation,
        state_effect: StateEffectKind = StateEffectKind.NONE,
        supporting_symbol_ids: tuple[str, ...] = (),
        supporting_field_name: str = "",
    ) -> str | None:
        if len(self.nodes) >= self.flow_limits.max_nodes:
            self.truncated = True
            self.is_complete = False
            return None
        node_id = (
            f"dfn:{containing_symbol_id}:{kind.value}:{location.line_start}:"
            f"{location.char_col_start}:{len(self.nodes)}"
        )
        self.nodes.append(
            DataFlowNode(
                node_id=node_id,
                kind=kind,
                label=label,
                module_name=module_name,
                relative_path=relative_path,
                containing_symbol_id=containing_symbol_id,
                expression=expression,
                location=location,
                state_effect=state_effect,
                supporting_symbol_ids=supporting_symbol_ids,
                supporting_field_name=supporting_field_name,
            )
        )
        return node_id

    def add_edge(
        self,
        *,
        source_node_id: str | None,
        target_node_id: str | None,
        kind: DataFlowEdgeKind,
        module_name: str,
        relative_path: str,
        containing_symbol_id: str,
        expression: str,
        location: CodeLocation,
        analysis_method: str,
        explanation: str,
        supporting_call_edge_id: str = "",
        supporting_symbol_ids: tuple[str, ...] = (),
        uncertainty_reason: str = "",
    ) -> None:
        if source_node_id is None or target_node_id is None:
            return
        if len(self.edges) >= self.flow_limits.max_edges:
            self.truncated = True
            self.is_complete = False
            return
        edge_id = (
            f"dfe:{containing_symbol_id}:{kind.value}:{location.line_start}:"
            f"{location.char_col_start}:{len(self.edges)}"
        )
        self.edges.append(
            DataFlowEdge(
                edge_id=edge_id,
                source_node_id=source_node_id,
                target_node_id=target_node_id,
                kind=kind,
                module_name=module_name,
                relative_path=relative_path,
                containing_symbol_id=containing_symbol_id,
                expression=expression,
                location=location,
                analysis_method=analysis_method,
                explanation=explanation,
                supporting_call_edge_id=supporting_call_edge_id,
                supporting_symbol_ids=supporting_symbol_ids,
                uncertainty_reason=uncertainty_reason,
            )
        )

    def link_interprocedural_flows(self) -> int:
        """Connect caller arguments -> callee parameters and callee returns -> call results."""
        count = 0
        for pending in self.pending_calls[: self.flow_limits.max_edges]:
            if len(self.edges) >= self.flow_limits.max_edges:
                self.truncated = True
                self.is_complete = False
                break
            callee_id = pending.call_edge.callee_symbol_id
            if callee_id is None:
                continue
            callee_sym = self.symbol_by_id.get(callee_id)
            if callee_sym is None or callee_sym.kind == SymbolKind.CLASS:
                continue
            callee_params = self.param_nodes_by_symbol.get(callee_id, {})
            if not callee_params and callee_id not in self.return_nodes_by_symbol:
                continue

            # Skip leading self/cls for bound method calls
            param_names = [p.name for p in callee_sym.parameters]
            if (
                pending.call_edge.relationship_kind
                in {CallRelationshipKind.METHOD_CALL, CallRelationshipKind.CLASS_OR_STATIC_METHOD_CALL}
                and param_names
                and param_names[0] in {"self", "cls"}
                and not callee_sym.is_staticmethod
            ):
                param_names = param_names[1:]

            for idx, arg_nid in enumerate(pending.arg_node_ids):
                if idx >= len(param_names):
                    break
                pname = param_names[idx]
                target_param_nid = callee_params.get(pname)
                if target_param_nid is not None:
                    self.add_edge(
                        source_node_id=arg_nid,
                        target_node_id=target_param_nid,
                        kind=DataFlowEdgeKind.ARGUMENT_PASSING,
                        module_name=pending.module_name,
                        relative_path=pending.relative_path,
                        containing_symbol_id=pending.caller_symbol_id,
                        expression=pending.expression,
                        location=pending.call_site,
                        analysis_method="interprocedural_positional_arg",
                        explanation=(
                            f"Positional argument {idx} flows into parameter '{pname}' "
                            f"of '{callee_sym.qualified_name}'."
                        ),
                        supporting_call_edge_id=pending.call_edge.edge_id,
                        supporting_symbol_ids=(pending.caller_symbol_id, callee_id),
                    )
                    count += 1

            for kw_name, arg_nid in pending.kwarg_node_ids.items():
                target_param_nid = callee_params.get(kw_name)
                if target_param_nid is not None:
                    self.add_edge(
                        source_node_id=arg_nid,
                        target_node_id=target_param_nid,
                        kind=DataFlowEdgeKind.ARGUMENT_PASSING,
                        module_name=pending.module_name,
                        relative_path=pending.relative_path,
                        containing_symbol_id=pending.caller_symbol_id,
                        expression=pending.expression,
                        location=pending.call_site,
                        analysis_method="interprocedural_keyword_arg",
                        explanation=(
                            f"Keyword argument '{kw_name}' flows into parameter '{kw_name}' "
                            f"of '{callee_sym.qualified_name}'."
                        ),
                        supporting_call_edge_id=pending.call_edge.edge_id,
                        supporting_symbol_ids=(pending.caller_symbol_id, callee_id),
                    )
                    count += 1

            for ret_nid in self.return_nodes_by_symbol.get(callee_id, [])[
                : self.flow_limits.max_candidate_relationships
            ]:
                self.add_edge(
                    source_node_id=ret_nid,
                    target_node_id=pending.call_result_node_id,
                    kind=DataFlowEdgeKind.RETURN_PROPAGATION,
                    module_name=pending.module_name,
                    relative_path=pending.relative_path,
                    containing_symbol_id=pending.caller_symbol_id,
                    expression=pending.expression,
                    location=pending.call_site,
                    analysis_method="interprocedural_return_value",
                    explanation=(
                        f"Return value of '{callee_sym.qualified_name}' propagates "
                        f"to call site in '{pending.module_name}'."
                    ),
                    supporting_call_edge_id=pending.call_edge.edge_id,
                    supporting_symbol_ids=(pending.caller_symbol_id, callee_id),
                )
                count += 1
        return count


class _FunctionFlowAnalyzer:
    """Intra-procedural data-flow analyzer for a single function/method body."""

    def __init__(
        self,
        *,
        builder: _DataFlowBuilder,
        scanned: ScannedFile,
        indexed_module: IndexedModule,
        sym: IndexedSymbol,
        fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
        source_lines: list[str],
    ) -> None:
        self.builder = builder
        self.scanned = scanned
        self.mod = indexed_module
        self.sym = sym
        self.fn = fn_node
        self.source_lines = source_lines
        self.rel_path = scanned.file_record.relative_path

        self.expr_count = 0
        self.fn_node_count = 0
        self.var_env: dict[str, str] = {}
        self.param_nodes: dict[str, str] = {}
        self.return_nodes: list[str] = []

    def _loc(self, node: ast.AST) -> CodeLocation:
        return make_code_location(
            self.scanned.file_record,
            self.source_lines,
            node,
            max_excerpt_chars=self.builder.scanner_limits.max_excerpt_chars,
        )

    def _bump_expr(self, node: ast.AST) -> bool:
        self.expr_count += 1
        if self.expr_count > self.builder.flow_limits.max_expressions_per_function:
            self.builder.truncated = True
            self.builder.is_complete = False
            self.builder.add_diag(
                ScanIssueSeverity.WARNING,
                "FUNCTION_EXPR_LIMIT_EXCEEDED",
                f"Expression limit reached in '{self.sym.qualified_name}'.",
                self.rel_path,
                getattr(node, "lineno", None),
            )
            return False
        return True

    def _node(
        self,
        kind: DataFlowNodeKind,
        label: str,
        node: ast.AST,
        *,
        expr: str | None = None,
        state_effect: StateEffectKind = StateEffectKind.NONE,
        supporting_symbol_ids: tuple[str, ...] = (),
        supporting_field_name: str = "",
    ) -> str | None:
        if self.fn_node_count >= self.builder.flow_limits.max_function_nodes:
            self.builder.truncated = True
            self.builder.is_complete = False
            return None
        self.fn_node_count += 1
        loc = self._loc(node)
        expr_text = (
            expr
            if expr is not None
            else format_ast_expr(node, max_chars=self.builder.scanner_limits.max_format_chars)
        )
        return self.builder.add_node(
            kind=kind,
            label=label,
            module_name=self.mod.module_name,
            relative_path=self.rel_path,
            containing_symbol_id=self.sym.symbol_id,
            expression=expr_text,
            location=loc,
            state_effect=state_effect,
            supporting_symbol_ids=supporting_symbol_ids,
            supporting_field_name=supporting_field_name,
        )

    def _edge(
        self,
        src: str | None,
        dst: str | None,
        kind: DataFlowEdgeKind,
        node: ast.AST,
        *,
        method: str,
        explanation: str,
        expr: str | None = None,
        supporting_call_edge_id: str = "",
        supporting_symbol_ids: tuple[str, ...] = (),
        uncertainty_reason: str = "",
    ) -> None:
        loc = self._loc(node)
        expr_text = (
            expr
            if expr is not None
            else format_ast_expr(node, max_chars=self.builder.scanner_limits.max_format_chars)
        )
        self.builder.add_edge(
            source_node_id=src,
            target_node_id=dst,
            kind=kind,
            module_name=self.mod.module_name,
            relative_path=self.rel_path,
            containing_symbol_id=self.sym.symbol_id,
            expression=expr_text,
            location=loc,
            analysis_method=method,
            explanation=explanation,
            supporting_call_edge_id=supporting_call_edge_id,
            supporting_symbol_ids=supporting_symbol_ids,
            uncertainty_reason=uncertainty_reason,
        )

    def analyze(self) -> None:
        is_route = self.sym.symbol_id in self.builder.routes_by_handler
        depends_params = self.builder.depends_params_by_handler.get(self.sym.symbol_id, set())

        # Register parameters and framework-aware external input sources
        for param in self.sym.parameters:
            nid = self._node(
                DataFlowNodeKind.FUNCTION_PARAMETER,
                param.name,
                self.fn,
                expr=f"{param.name}: {param.annotation}" if param.annotation else param.name,
                supporting_symbol_ids=(self.sym.symbol_id,),
            )
            if nid is None:
                continue
            self.var_env[param.name] = nid
            self.param_nodes[param.name] = nid

            if is_route and param.name not in depends_params and param.name not in {"self", "cls"}:
                ann = param.annotation
                schema = self.builder.schemas_by_mod_name.get((self.mod.module_name, ann))
                if schema is None and ann in self.builder.schemas_by_name:
                    hits = self.builder.schemas_by_name[ann]
                    if len(hits) == 1:
                        schema = hits[0]
                ext_label = (
                    f"request_body:{ann}" if schema is not None else f"route_param:{param.name}"
                )
                ext_sup = (
                    (self.sym.symbol_id, schema.symbol_id)
                    if schema is not None
                    else (self.sym.symbol_id,)
                )
                ext_nid = self._node(
                    DataFlowNodeKind.EXTERNAL_INPUT,
                    ext_label,
                    self.fn,
                    expr=ext_label,
                    supporting_symbol_ids=ext_sup,
                )
                self._edge(
                    ext_nid,
                    nid,
                    DataFlowEdgeKind.ASSIGNMENT,
                    self.fn,
                    method="framework_input_source",
                    explanation=(
                        f"Route handler parameter '{param.name}' is structurally identified "
                        f"as a potential framework input ({ext_label})."
                    ),
                    supporting_symbol_ids=ext_sup,
                )

        self._walk_stmts(self.fn.body)
        self.builder.param_nodes_by_symbol[self.sym.symbol_id] = self.param_nodes
        self.builder.return_nodes_by_symbol[self.sym.symbol_id] = self.return_nodes

    def _walk_stmts(self, stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # Nested symbols are analyzed as their own IndexedSymbol entries
                continue
            if not self._bump_expr(stmt):
                return
            if isinstance(stmt, ast.Assign):
                val_nid = self._eval_expr(stmt.value)
                # Chained assignments: a = b = expr
                for tgt in stmt.targets:
                    self._assign_target(tgt, val_nid, stmt)
            elif isinstance(stmt, ast.AnnAssign):
                val_nid = self._eval_expr(stmt.value) if stmt.value is not None else None
                if val_nid is not None:
                    self._assign_target(stmt.target, val_nid, stmt)
            elif isinstance(stmt, ast.AugAssign):
                rhs_nid = self._eval_expr(stmt.value)
                lhs_label = format_ast_expr(
                    stmt.target, max_chars=self.builder.scanner_limits.max_format_chars
                )
                is_attr = isinstance(stmt.target, ast.Attribute)
                op_nid = self._node(
                    DataFlowNodeKind.STATE_OPERATION,
                    f"augassign:{lhs_label}",
                    stmt,
                    state_effect=StateEffectKind.STATE_MUTATION,
                )
                self._edge(
                    rhs_nid,
                    op_nid,
                    DataFlowEdgeKind.TRANSFORMATION,
                    stmt,
                    method="augmented_assignment",
                    explanation=f"Augmented assignment mutates '{lhs_label}'.",
                )
                if is_attr:
                    self._edge(
                        op_nid,
                        op_nid,
                        DataFlowEdgeKind.ATTRIBUTE_WRITE,
                        stmt,
                        method="attribute_mutation",
                        explanation=f"Attribute '{lhs_label}' mutated in place.",
                    )
                elif isinstance(stmt.target, ast.Name) and op_nid is not None:
                    prev_nid = self.var_env.get(stmt.target.id)
                    self._edge(
                        prev_nid,
                        op_nid,
                        DataFlowEdgeKind.ASSIGNMENT,
                        stmt,
                        method="augmented_assignment_prev",
                        explanation=f"Previous value of '{stmt.target.id}' feeds augmented update.",
                    )
                    self.var_env[stmt.target.id] = op_nid
            elif isinstance(stmt, ast.Delete):
                for tgt in stmt.targets:
                    lbl = format_ast_expr(
                        tgt, max_chars=self.builder.scanner_limits.max_format_chars
                    )
                    del_nid = self._node(
                        DataFlowNodeKind.STATE_OPERATION,
                        f"delete:{lbl}",
                        stmt,
                        state_effect=StateEffectKind.STATE_MUTATION,
                    )
                    edge_kind = (
                        DataFlowEdgeKind.COLLECTION_MUTATION
                        if isinstance(tgt, ast.Subscript)
                        else DataFlowEdgeKind.ATTRIBUTE_WRITE
                    )
                    if isinstance(tgt, ast.Subscript):
                        col_nid = self._eval_expr(tgt.value)
                        self._edge(
                            col_nid,
                            del_nid,
                            edge_kind,
                            stmt,
                            method="delete_subscript",
                            explanation=f"Deletion mutates collection '{lbl}'.",
                        )
                    elif isinstance(tgt, ast.Attribute):
                        obj_nid = self._eval_expr(tgt.value)
                        self._edge(
                            obj_nid,
                            del_nid,
                            edge_kind,
                            stmt,
                            method="delete_attribute",
                            explanation=f"Deletion mutates attribute '{lbl}'.",
                        )
            elif isinstance(stmt, ast.Return):
                ret_expr = self._eval_expr(stmt.value) if stmt.value is not None else None
                ret_nid = self._node(
                    DataFlowNodeKind.RETURN_VALUE,
                    "return",
                    stmt,
                )
                if ret_nid is not None:
                    self.return_nodes.append(ret_nid)
                    self._edge(
                        ret_expr,
                        ret_nid,
                        DataFlowEdgeKind.RETURN_PROPAGATION,
                        stmt,
                        method="return_statement",
                        explanation="Expression value propagates to function return.",
                    )
            elif isinstance(stmt, ast.Raise):
                exc_nid = self._eval_expr(stmt.exc) if stmt.exc is not None else None
                val_nid = self._node(
                    DataFlowNodeKind.VALIDATION,
                    f"raise:{format_ast_expr(stmt.exc, max_chars=60) if stmt.exc else 'reraise'}",
                    stmt,
                )
                self._edge(
                    exc_nid,
                    val_nid,
                    DataFlowEdgeKind.VALIDATION_CHECK,
                    stmt,
                    method="raise_statement",
                    explanation="Raises exception to reject or abort current execution path.",
                )
            elif isinstance(stmt, ast.Assert):
                test_nid = self._eval_expr(stmt.test)
                val_nid = self._node(
                    DataFlowNodeKind.VALIDATION,
                    "assert",
                    stmt,
                )
                self._edge(
                    test_nid,
                    val_nid,
                    DataFlowEdgeKind.VALIDATION_CHECK,
                    stmt,
                    method="assert_statement",
                    explanation="Assertion validates condition.",
                )
            elif isinstance(stmt, ast.If):
                test_nid = self._eval_expr(stmt.test)
                exit_action = _branch_contains_exit(stmt.body)
                cond_label = f"if:{exit_action}" if exit_action else "if_condition"
                cond_kind = DataFlowNodeKind.VALIDATION if exit_action else DataFlowNodeKind.CONDITION
                cond_nid = self._node(cond_kind, cond_label, stmt.test)
                self._edge(
                    test_nid,
                    cond_nid,
                    DataFlowEdgeKind.VALIDATION_CHECK
                    if exit_action
                    else DataFlowEdgeKind.CONDITION_DEPENDENCY,
                    stmt.test,
                    method="if_condition",
                    explanation=(
                        f"Branch condition guards '{exit_action}'."
                        if exit_action
                        else "Branch condition evaluated."
                    ),
                )
                self._walk_stmts(stmt.body)
                self._walk_stmts(stmt.orelse)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                iter_nid = self._eval_expr(stmt.iter)
                self._assign_target(stmt.target, iter_nid, stmt)
                self._walk_stmts(stmt.body)
                self._walk_stmts(stmt.orelse)
            elif isinstance(stmt, ast.While):
                test_nid = self._eval_expr(stmt.test)
                cond_nid = self._node(DataFlowNodeKind.CONDITION, "while_condition", stmt.test)
                self._edge(
                    test_nid,
                    cond_nid,
                    DataFlowEdgeKind.CONDITION_DEPENDENCY,
                    stmt.test,
                    method="while_condition",
                    explanation="Loop condition evaluated.",
                )
                self._walk_stmts(stmt.body)
                self._walk_stmts(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    ctx_nid = self._eval_expr(item.context_expr)
                    if item.optional_vars is not None:
                        self._assign_target(item.optional_vars, ctx_nid, stmt)
                self._walk_stmts(stmt.body)
            elif isinstance(stmt, ast.Try):
                self._walk_stmts(stmt.body)
                for handler in stmt.handlers:
                    self._walk_stmts(handler.body)
                self._walk_stmts(stmt.orelse)
                self._walk_stmts(stmt.finalbody)
            elif isinstance(stmt, ast.Expr):
                self._eval_expr(stmt.value)

    def _assign_target(self, target: ast.expr, val_nid: str | None, stmt: ast.stmt) -> None:
        if isinstance(target, ast.Name):
            local_nid = self._node(DataFlowNodeKind.LOCAL_VARIABLE, target.id, target)
            if local_nid is not None:
                self.var_env[target.id] = local_nid
                self._edge(
                    val_nid,
                    local_nid,
                    DataFlowEdgeKind.ASSIGNMENT,
                    stmt,
                    method="local_assignment",
                    explanation=f"Assigned value to local variable '{target.id}'.",
                )
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign_target(elt, val_nid, stmt)
        elif isinstance(target, ast.Attribute):
            attr_path = _dotted_expr(target) or format_ast_expr(
                target, max_chars=self.builder.scanner_limits.max_format_chars
            )
            write_nid = self._node(
                DataFlowNodeKind.STATE_OPERATION,
                f"attr_write:{attr_path}",
                target,
                state_effect=StateEffectKind.STATE_MUTATION,
            )
            self._edge(
                val_nid,
                write_nid,
                DataFlowEdgeKind.ATTRIBUTE_WRITE,
                stmt,
                method="attribute_assignment",
                explanation=f"Assignment mutates attribute '{attr_path}'.",
            )
        elif isinstance(target, ast.Subscript):
            sub_label = format_ast_expr(
                target, max_chars=self.builder.scanner_limits.max_format_chars
            )
            mut_nid = self._node(
                DataFlowNodeKind.STATE_OPERATION,
                f"subscript_write:{sub_label}",
                target,
                state_effect=StateEffectKind.STATE_MUTATION,
            )
            col_nid = self._eval_expr(target.value)
            key_nid = self._eval_expr(target.slice)
            self._edge(
                val_nid,
                mut_nid,
                DataFlowEdgeKind.COLLECTION_MUTATION,
                stmt,
                method="subscript_assignment",
                explanation=f"Indexed assignment mutates collection '{sub_label}'.",
            )
            self._edge(
                col_nid,
                mut_nid,
                DataFlowEdgeKind.STATE_MUTATION,
                stmt,
                method="subscript_target_collection",
                explanation=f"Collection '{format_ast_expr(target.value, max_chars=60)}' is mutated.",
            )
            self._edge(
                key_nid,
                mut_nid,
                DataFlowEdgeKind.ASSIGNMENT,
                stmt,
                method="subscript_key",
                explanation="Index/key selects mutated entry.",
            )

    def _eval_expr(self, expr: ast.expr | None) -> str | None:
        if expr is None:
            return None
        if not self._bump_expr(expr):
            return None

        if isinstance(expr, ast.Constant):
            return self._node(DataFlowNodeKind.CONSTANT, repr(expr.value)[:40], expr)

        if isinstance(expr, ast.Name):
            existing = self.var_env.get(expr.id)
            if existing is not None:
                return existing
            return self._node(DataFlowNodeKind.LOCAL_VARIABLE, expr.id, expr)

        if isinstance(expr, ast.Attribute):
            attr_path = _dotted_expr(expr) or format_ast_expr(
                expr, max_chars=self.builder.scanner_limits.max_format_chars
            )
            owner_nid = self._eval_expr(expr.value)
            attr_nid = self._node(
                DataFlowNodeKind.ATTRIBUTE_ACCESS,
                attr_path,
                expr,
                supporting_field_name=expr.attr,
            )
            self._edge(
                owner_nid,
                attr_nid,
                DataFlowEdgeKind.ATTRIBUTE_READ,
                expr,
                method="attribute_read",
                explanation=f"Reads attribute '{expr.attr}' -> '{attr_path}'.",
            )
            return attr_nid

        if isinstance(expr, ast.Subscript):
            col_nid = self._eval_expr(expr.value)
            _ = self._eval_expr(expr.slice)
            lbl = format_ast_expr(expr, max_chars=self.builder.scanner_limits.max_format_chars)
            sub_nid = self._node(
                DataFlowNodeKind.COLLECTION_ACCESS,
                f"subscript_read:{lbl}",
                expr,
                state_effect=StateEffectKind.STATE_READ,
            )
            self._edge(
                col_nid,
                sub_nid,
                DataFlowEdgeKind.COLLECTION_READ,
                expr,
                method="subscript_read",
                explanation=f"Indexed lookup reads from collection '{lbl}'.",
            )
            return sub_nid

        if isinstance(expr, ast.Compare):
            left_nid = self._eval_expr(expr.left)
            op_names = [type(op).__name__ for op in expr.ops]
            is_membership = any(isinstance(op, (ast.In, ast.NotIn)) for op in expr.ops)
            cmp_nid = self._node(
                DataFlowNodeKind.COLLECTION_ACCESS
                if is_membership
                else DataFlowNodeKind.CONDITION,
                f"compare:{','.join(op_names)}",
                expr,
                state_effect=StateEffectKind.STATE_READ if is_membership else StateEffectKind.NONE,
            )
            self._edge(
                left_nid,
                cmp_nid,
                DataFlowEdgeKind.CONDITION_DEPENDENCY,
                expr,
                method="compare_operand",
                explanation=f"Left operand participates in comparison ({','.join(op_names)}).",
            )
            for comp in expr.comparators:
                comp_nid = self._eval_expr(comp)
                edge_kind = (
                    DataFlowEdgeKind.COLLECTION_READ
                    if is_membership
                    else DataFlowEdgeKind.CONDITION_DEPENDENCY
                )
                self._edge(
                    comp_nid,
                    cmp_nid,
                    edge_kind,
                    expr,
                    method="membership_check" if is_membership else "compare_operand",
                    explanation=(
                        "Membership check reads collection without mutating it."
                        if is_membership
                        else "Comparator operand participates in condition."
                    ),
                )
            return cmp_nid

        if isinstance(expr, ast.BoolOp):
            bool_nid = self._node(
                DataFlowNodeKind.CONDITION,
                f"boolop:{type(expr.op).__name__}",
                expr,
            )
            for v in expr.values:
                v_nid = self._eval_expr(v)
                self._edge(
                    v_nid,
                    bool_nid,
                    DataFlowEdgeKind.CONDITION_DEPENDENCY,
                    expr,
                    method="bool_op",
                    explanation="Operand feeds boolean condition.",
                )
            return bool_nid

        if isinstance(expr, ast.IfExp):
            cond_nid = self._eval_expr(expr.test)
            body_nid = self._eval_expr(expr.body)
            else_nid = self._eval_expr(expr.orelse)
            res_nid = self._node(DataFlowNodeKind.CONDITION, "ternary_expr", expr)
            self._edge(
                cond_nid,
                res_nid,
                DataFlowEdgeKind.CONDITION_DEPENDENCY,
                expr,
                method="conditional_expression",
                explanation="Condition selects ternary result.",
            )
            self._edge(
                body_nid,
                res_nid,
                DataFlowEdgeKind.TRANSFORMATION,
                expr,
                method="conditional_true_branch",
                explanation="True branch flows into ternary expression result.",
            )
            self._edge(
                else_nid,
                res_nid,
                DataFlowEdgeKind.TRANSFORMATION,
                expr,
                method="conditional_false_branch",
                explanation="False branch flows into ternary expression result.",
            )
            return res_nid

        if isinstance(expr, ast.Call):
            return self._eval_call(expr)

        if isinstance(expr, (ast.BinOp, ast.UnaryOp)):
            op_nid = self._node(
                DataFlowNodeKind.CALL_RESULT,
                type(expr.op).__name__,
                expr,
            )
            for child in ast.iter_child_nodes(expr):
                if isinstance(child, ast.expr):
                    c_nid = self._eval_expr(child)
                    self._edge(
                        c_nid,
                        op_nid,
                        DataFlowEdgeKind.TRANSFORMATION,
                        expr,
                        method="operator_transformation",
                        explanation=f"Operand feeds '{type(expr.op).__name__}' expression.",
                    )
            return op_nid

        if isinstance(expr, ast.Await):
            return self._eval_expr(expr.value)

        if isinstance(expr, (ast.Tuple, ast.List, ast.Set, ast.Dict, ast.JoinedStr)):
            col_nid = self._node(
                DataFlowNodeKind.COLLECTION_ACCESS,
                type(expr).__name__,
                expr,
            )
            for child in ast.iter_child_nodes(expr):
                if isinstance(child, ast.expr):
                    c_nid = self._eval_expr(child)
                    self._edge(
                        c_nid,
                        col_nid,
                        DataFlowEdgeKind.ASSIGNMENT,
                        expr,
                        method="composite_literal",
                        explanation="Element flows into composite literal.",
                    )
            return col_nid

        return self._node(
            DataFlowNodeKind.UNKNOWN_VALUE,
            type(expr).__name__,
            expr,
        )

    def _eval_call(self, call: ast.Call) -> str | None:
        loc = self._loc(call)
        expr_str = format_ast_expr(call, max_chars=self.builder.scanner_limits.max_format_chars)
        call_edges = self.builder.call_edges_by_loc.get(
            (self.rel_path, loc.line_start, loc.char_col_start), []
        )
        primary_call_edge = call_edges[0] if call_edges else None

        # Detect known collection read vs mutation methods (e.g. .get vs .pop/.append)
        state_effect = StateEffectKind.NONE
        coll_edge_kind: DataFlowEdgeKind | None = None
        receiver_nid: str | None = None
        if isinstance(call.func, ast.Attribute):
            receiver_nid = self._eval_expr(call.func.value)
            method_name = call.func.attr
            if method_name in _COLLECTION_MUTATE_METHODS:
                state_effect = StateEffectKind.STATE_MUTATION
                coll_edge_kind = DataFlowEdgeKind.COLLECTION_MUTATION
            elif method_name in _COLLECTION_READ_METHODS:
                state_effect = StateEffectKind.STATE_READ
                coll_edge_kind = DataFlowEdgeKind.COLLECTION_READ
            elif primary_call_edge is None or primary_call_edge.classification == ResolutionClassification.UNRESOLVED_DYNAMIC:
                state_effect = StateEffectKind.UNKNOWN_EFFECT

        arg_nids: list[str] = []
        for arg in call.args:
            a_nid = self._eval_expr(arg)
            if a_nid is not None:
                arg_nids.append(a_nid)

        kwarg_nids: dict[str, str] = {}
        for kw in call.keywords:
            k_nid = self._eval_expr(kw.value)
            if k_nid is not None and kw.arg is not None:
                kwarg_nids[kw.arg] = k_nid

        res_kind = (
            DataFlowNodeKind.STATE_OPERATION
            if state_effect == StateEffectKind.STATE_MUTATION
            else DataFlowNodeKind.CALL_RESULT
        )
        res_nid = self._node(
            res_kind,
            expr_str[:60],
            call,
            expr=expr_str,
            state_effect=state_effect,
            supporting_symbol_ids=(
                (primary_call_edge.callee_symbol_id,)
                if primary_call_edge and primary_call_edge.callee_symbol_id
                else ()
            ),
        )

        if receiver_nid is not None and coll_edge_kind is not None:
            self._edge(
                receiver_nid,
                res_nid,
                coll_edge_kind,
                call,
                method="known_collection_method",
                explanation=(
                    f"Call '.{call.func.attr}(...)' is classified as {coll_edge_kind.value}."
                ),
            )

        for a_nid in arg_nids:
            self._edge(
                a_nid,
                res_nid,
                DataFlowEdgeKind.ARGUMENT_PASSING,
                call,
                method="call_argument",
                explanation="Argument flows into call expression.",
                supporting_call_edge_id=primary_call_edge.edge_id if primary_call_edge else "",
            )
        for kw_nid in kwarg_nids.values():
            self._edge(
                kw_nid,
                res_nid,
                DataFlowEdgeKind.ARGUMENT_PASSING,
                call,
                method="call_keyword_argument",
                explanation="Keyword argument flows into call expression.",
                supporting_call_edge_id=primary_call_edge.edge_id if primary_call_edge else "",
            )

        if (
            res_nid is not None
            and primary_call_edge is not None
            and primary_call_edge.classification == ResolutionClassification.INFERRED_STRUCTURAL
            and primary_call_edge.callee_symbol_id is not None
        ):
            self.builder.pending_calls.append(
                _PendingCallSite(
                    caller_symbol_id=self.sym.symbol_id,
                    call_edge=primary_call_edge,
                    call_result_node_id=res_nid,
                    arg_node_ids=arg_nids,
                    kwarg_node_ids=kwarg_nids,
                    call_site=loc,
                    module_name=self.mod.module_name,
                    relative_path=self.rel_path,
                    expression=expr_str,
                )
            )
        elif primary_call_edge is not None and primary_call_edge.classification == ResolutionClassification.UNRESOLVED_DYNAMIC:
            self.builder.add_diag(
                ScanIssueSeverity.WARNING,
                "UNRESOLVED_CALL_FLOW",
                f"Call '{expr_str}' is unresolved; inter-procedural flow stops at call site.",
                self.rel_path,
                loc.line_start,
            )

        return res_nid


def build_data_flow_graph(
    index: CodebaseIndex,
    call_graph: CallGraph,
    root_path: str | Path,
    *,
    limits: ScannerLimits | None = None,
    flow_limits: DataFlowLimits | None = None,
) -> DataFlowGraph:
    """Build a deterministic, bounded static ``DataFlowGraph`` (M10.4)."""
    if not isinstance(index, CodebaseIndex):
        raise ValueError("index must be a CodebaseIndex instance.")
    if not isinstance(call_graph, CallGraph):
        raise ValueError("call_graph must be a CallGraph instance.")

    active_scanner_limits = limits if limits is not None else ScannerLimits()
    if not isinstance(active_scanner_limits, ScannerLimits):
        raise ValueError("limits must be a ScannerLimits instance.")

    active_flow_limits = flow_limits if flow_limits is not None else DataFlowLimits()
    if not isinstance(active_flow_limits, DataFlowLimits):
        raise ValueError("flow_limits must be a DataFlowLimits instance.")

    scan_res = scan_project(root_path, limits=active_scanner_limits)
    builder = _DataFlowBuilder(
        index=index,
        call_graph=call_graph,
        scanner_limits=active_scanner_limits,
        flow_limits=active_flow_limits,
    )
    if scan_res.truncated:
        builder.truncated = True
        builder.is_complete = False
    if not scan_res.snapshot_consistent:
        builder.is_complete = False

    scanned_by_path: dict[str, ScannedFile] = {
        sf.file_record.relative_path: sf for sf in scan_res.scanned_files
    }

    for mod in index.modules:
        if mod.parse_status != "PARSED":
            builder.is_complete = False
            continue
        sf = scanned_by_path.get(mod.relative_path)
        if sf is None or sf.file_record.file_sha256 != mod.file_sha256:
            builder.is_complete = False
            builder.add_diag(
                ScanIssueSeverity.WARNING,
                "SNAPSHOT_MISMATCH",
                f"File '{mod.relative_path}' changed or missing since CodebaseIndex was built.",
                mod.relative_path,
                None,
            )
            continue

        try:
            tree = ast.parse(sf.source_text, filename=mod.relative_path, type_comments=False)
        except (SyntaxError, RecursionError, ValueError) as exc:
            builder.is_complete = False
            builder.add_diag(
                ScanIssueSeverity.ERROR,
                "PARSE_ERROR",
                f"Failed to parse '{mod.relative_path}': {exc}",
                mod.relative_path,
                getattr(exc, "lineno", None),
            )
            continue

        source_lines = sf.source_text.splitlines(keepends=True)
        sym_lookup: dict[tuple[int, int, str], IndexedSymbol] = {
            (s.location.line_start, s.location.char_col_start, s.name): s
            for s in index.symbols
            if s.module_name == mod.module_name and s.kind != SymbolKind.CLASS
        }

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            loc = make_code_location(
                sf.file_record,
                source_lines,
                node,
                max_excerpt_chars=active_scanner_limits.max_excerpt_chars,
            )
            sym = sym_lookup.get((loc.line_start, loc.char_col_start, node.name))
            if sym is None:
                continue
            analyzer = _FunctionFlowAnalyzer(
                builder=builder,
                scanned=sf,
                indexed_module=mod,
                sym=sym,
                fn_node=node,
                source_lines=source_lines,
            )
            analyzer.analyze()

    interproc_count = builder.link_interprocedural_flows()

    nodes = sorted(
        builder.nodes,
        key=lambda n: (n.relative_path, n.location.line_start, n.location.char_col_start, n.kind.value, n.label),
    )
    edges = sorted(
        builder.edges,
        key=lambda e: (e.relative_path, e.location.line_start, e.location.char_col_start, e.kind.value, e.source_node_id, e.target_node_id),
    )
    diagnostics = sorted(
        builder.diagnostics,
        key=lambda d: (d.relative_path, d.line or 0, d.code, d.message),
    )

    state_read_count = sum(1 for n in nodes if n.state_effect == StateEffectKind.STATE_READ)
    state_mutation_count = sum(1 for n in nodes if n.state_effect == StateEffectKind.STATE_MUTATION)
    validation_check_count = sum(1 for e in edges if e.kind == DataFlowEdgeKind.VALIDATION_CHECK)

    preliminary = _to_json_compatible(
        {
            "schema_version": DATA_FLOW_VERSION,
            "index_sha256": index.index_sha256,
            "graph_sha256": call_graph.graph_sha256,
            "limits": active_flow_limits,
            "nodes": tuple(nodes),
            "edges": tuple(edges),
            "diagnostics": tuple(diagnostics),
            "state_read_count": state_read_count,
            "state_mutation_count": state_mutation_count,
            "validation_check_count": validation_check_count,
            "interprocedural_edge_count": interproc_count,
            "is_complete": builder.is_complete,
            "truncated": builder.truncated,
        }
    )
    data_flow_sha256 = _compute_sha256(preliminary)

    return DataFlowGraph(
        schema_version=DATA_FLOW_VERSION,
        index_sha256=index.index_sha256,
        graph_sha256=call_graph.graph_sha256,
        limits=active_flow_limits,
        nodes=tuple(nodes),
        edges=tuple(edges),
        diagnostics=tuple(diagnostics),
        state_read_count=state_read_count,
        state_mutation_count=state_mutation_count,
        validation_check_count=validation_check_count,
        interprocedural_edge_count=interproc_count,
        is_complete=builder.is_complete,
        truncated=builder.truncated,
        data_flow_sha256=data_flow_sha256,
    )
