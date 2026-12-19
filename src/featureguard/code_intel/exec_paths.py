"""Deterministic, bounded execution-path and control-flow analysis (M10.5).

Combines ``CodebaseIndex`` (M10.2), ``CallGraph`` (M10.3), and ``DataFlowGraph``
(M10.4) to build compact per-entry-point control-flow graphs and derive a bounded
number of representative static execution paths without executing candidate code.

A structurally possible path is never a runtime-observed path; M4 remains the
sole verification authority.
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
from featureguard.code_intel.config import ExecutionPathLimits, ScannerLimits
from featureguard.code_intel.data_flow import (
    DataFlowGraph,
    DataFlowNode,
    DataFlowNodeKind,
    StateEffectKind,
)
from featureguard.code_intel.index import CodebaseIndex, IndexedSymbol
from featureguard.code_intel.models import (
    CodeLocation,
    EvidenceOrigin,
    ScanIssueSeverity,
    SymbolKind,
)
from featureguard.code_intel.scanner import ScannedFile, scan_project

EXEC_PATHS_VERSION = "1.0"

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


class ControlFlowNodeKind(StrEnum):
    """Kind of structural operation represented in a control-flow graph."""

    ENTRY = "entry"
    EXIT = "exit"
    CONDITION = "condition"
    BRANCH = "branch"
    MERGE = "merge"
    FUNCTION_CALL = "function_call"
    RETURN = "return"
    RAISE = "raise"
    EXCEPTION_HANDLER = "exception_handler"
    LOOP = "loop"
    STATE_READ = "state_read"
    STATE_MUTATION = "state_mutation"
    VALIDATION = "validation"
    UNKNOWN_OPERATION = "unknown_operation"


class ControlFlowEdgeKind(StrEnum):
    """Kind of transition between two control-flow nodes."""

    SEQUENTIAL = "sequential"
    TRUE_BRANCH = "true_branch"
    FALSE_BRANCH = "false_branch"
    LOOP_BACK = "loop_back"
    EXCEPTION = "exception"
    EARLY_RETURN = "early_return"
    FUNCTION_ENTRY = "function_entry"
    FUNCTION_RETURN = "function_return"
    UNKNOWN_TRANSITION = "unknown_transition"


class EntryPointKind(StrEnum):
    """Role classification for an execution-path analysis entry point."""

    ROUTE_HANDLER = "route_handler"
    APPLICATION_FACTORY = "application_factory"
    DEPENDENCY_FUNCTION = "dependency_function"
    CALLABLE = "callable"


class TerminationKind(StrEnum):
    """How a representative execution path terminates."""

    NORMAL_EXIT = "normal_exit"
    EARLY_RETURN = "early_return"
    EXCEPTION_RAISE = "exception_raise"
    TRUNCATED = "truncated"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ControlFlowNode:
    """Immutable node in a compact intra-/inter-procedural control-flow graph."""

    node_id: str
    kind: ControlFlowNodeKind
    label: str
    module_name: str
    relative_path: str
    containing_symbol_id: str
    expression: str
    location: CodeLocation
    supporting_call_edge_ids: tuple[str, ...] = ()
    supporting_data_flow_node_ids: tuple[str, ...] = ()
    supporting_data_flow_edge_ids: tuple[str, ...] = ()
    callee_symbol_id: str | None = None
    uncertainty_reason: str = ""
    origin: EvidenceOrigin = EvidenceOrigin.INFERRED_RELATIONSHIP


@dataclass(frozen=True)
class ControlFlowEdge:
    """Immutable transition between two ``ControlFlowNode`` instances."""

    edge_id: str
    source_node_id: str
    target_node_id: str
    kind: ControlFlowEdgeKind
    condition: str = ""
    explanation: str = ""


@dataclass(frozen=True)
class ExecutionPath:
    """Bounded representative execution path derived from a CFG."""

    path_id: str
    entry_symbol_id: str
    node_ids: tuple[str, ...]
    branch_decisions: tuple[str, ...]
    termination: TerminationKind
    termination_reason: str
    has_state_read: bool
    has_state_mutation: bool
    has_validation: bool
    diagnostic_codes: tuple[str, ...]
    is_complete: bool


@dataclass(frozen=True)
class ExecutionPathDiagnostic:
    """Structured diagnostic explaining uncertainty, limits, or unsupported CFG forms."""

    diagnostic_id: str
    severity: ScanIssueSeverity
    code: str
    message: str
    relative_path: str
    line: int | None = None


@dataclass(frozen=True)
class ExecutionPathSummary:
    """Bounded control-flow and representative-path summary for one entry point."""

    summary_id: str
    entry_symbol_id: str
    entry_qualified_name: str
    entry_kind: EntryPointKind
    route_id: str | None
    relative_path: str
    location: CodeLocation
    nodes: tuple[ControlFlowNode, ...]
    edges: tuple[ControlFlowEdge, ...]
    paths: tuple[ExecutionPath, ...]
    branches: tuple[str, ...]
    raises: tuple[str, ...]
    early_returns: int
    state_reads: tuple[str, ...]
    state_mutations: tuple[str, ...]
    supporting_call_edge_ids: tuple[str, ...]
    expanded_callee_symbol_ids: tuple[str, ...]
    diagnostics: tuple[ExecutionPathDiagnostic, ...]
    is_complete: bool
    truncated: bool
    summary_sha256: str


@dataclass(frozen=True)
class ExecutionPathReport:
    """Complete deterministic, bounded execution-path analysis report (M10.5)."""

    schema_version: str
    index_sha256: str
    graph_sha256: str
    data_flow_sha256: str
    limits: ExecutionPathLimits
    summaries: tuple[ExecutionPathSummary, ...]
    diagnostics: tuple[ExecutionPathDiagnostic, ...]
    total_nodes: int
    total_edges: int
    total_paths: int
    is_complete: bool
    truncated: bool
    report_sha256: str

    def summary_for_symbol(self, symbol_id: str) -> ExecutionPathSummary | None:
        """Return the ``ExecutionPathSummary`` for ``symbol_id``, if present."""
        for summary in self.summaries:
            if summary.entry_symbol_id == symbol_id:
                return summary
        return None

    def route_summaries(self) -> tuple[ExecutionPathSummary, ...]:
        """Return all summaries corresponding to HTTP route handlers."""
        return tuple(s for s in self.summaries if s.entry_kind == EntryPointKind.ROUTE_HANDLER)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this report."""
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


class _CFGBuilder:
    """Builds a compact CFG for an entry point with bounded interprocedural expansion."""

    def __init__(
        self,
        *,
        entry_sym: IndexedSymbol,
        entry_kind: EntryPointKind,
        route_id: str | None,
        index: CodebaseIndex,
        call_graph: CallGraph,
        data_flow: DataFlowGraph,
        parsed_funcs: dict[str, tuple[ScannedFile, list[str], ast.FunctionDef | ast.AsyncFunctionDef]],
        scanner_limits: ScannerLimits,
        path_limits: ExecutionPathLimits,
    ) -> None:
        self.entry_sym = entry_sym
        self.entry_kind = entry_kind
        self.route_id = route_id
        self.index = index
        self.call_graph = call_graph
        self.data_flow = data_flow
        self.parsed_funcs = parsed_funcs
        self.scanner_limits = scanner_limits
        self.limits = path_limits

        self.nodes: list[ControlFlowNode] = []
        self.edges: list[ControlFlowEdge] = []
        self.diagnostics: list[ExecutionPathDiagnostic] = []
        self.branches: list[str] = []
        self.raises: list[str] = []
        self.early_returns = 0
        self.state_reads: set[str] = set()
        self.state_mutations: set[str] = set()
        self.supporting_call_edges: set[str] = set()
        self.expanded_callees: set[str] = set()
        self.truncated = index.truncated or call_graph.truncated or data_flow.truncated
        self.is_complete = (
            call_graph.is_complete and data_flow.is_complete and not self.truncated
        )
        self.expansions_used = 0

        self.call_edges_by_loc: dict[tuple[str, int, int], list[CallGraphEdge]] = {}
        for edge in call_graph.edges:
            if edge.relationship_kind in _CALL_SITE_REL_KINDS:
                key = (
                    edge.call_site.relative_path,
                    edge.call_site.line_start,
                    edge.call_site.char_col_start,
                )
                self.call_edges_by_loc.setdefault(key, []).append(edge)

        self.df_nodes_by_sym_line: dict[tuple[str, int], list[DataFlowNode]] = {}
        for dfn in data_flow.nodes:
            self.df_nodes_by_sym_line.setdefault(
                (dfn.containing_symbol_id, dfn.location.line_start), []
            ).append(dfn)

    def _add_diag(
        self,
        severity: ScanIssueSeverity,
        code: str,
        message: str,
        relative_path: str,
        line: int | None = None,
    ) -> None:
        if len(self.diagnostics) >= self.limits.max_diagnostics:
            self.truncated = True
            self.is_complete = False
            return
        self.diagnostics.append(
            ExecutionPathDiagnostic(
                diagnostic_id=f"epdiag:{relative_path}:{code}:{line or 0}:{len(self.diagnostics)}",
                severity=severity,
                code=code,
                message=message,
                relative_path=relative_path,
                line=line,
            )
        )

    def _add_node(
        self,
        *,
        kind: ControlFlowNodeKind,
        label: str,
        sym: IndexedSymbol,
        expr: str,
        loc: CodeLocation,
        call_edge_ids: tuple[str, ...] = (),
        df_node_ids: tuple[str, ...] = (),
        callee_symbol_id: str | None = None,
        uncertainty_reason: str = "",
    ) -> str | None:
        if len(self.nodes) >= self.limits.max_nodes:
            self.truncated = True
            self.is_complete = False
            self._add_diag(
                ScanIssueSeverity.WARNING,
                "CFG_NODE_LIMIT_EXCEEDED",
                f"Control-flow node limit ({self.limits.max_nodes}) reached in '{self.entry_sym.qualified_name}'.",
                sym.location.relative_path,
                loc.line_start,
            )
            return None
        node_id = (
            f"cfn:{self.entry_sym.symbol_id}:{kind.value}:{loc.line_start}:"
            f"{loc.char_col_start}:{len(self.nodes)}"
        )
        self.nodes.append(
            ControlFlowNode(
                node_id=node_id,
                kind=kind,
                label=label,
                module_name=sym.module_name,
                relative_path=sym.location.relative_path,
                containing_symbol_id=sym.symbol_id,
                expression=expr,
                location=loc,
                supporting_call_edge_ids=call_edge_ids,
                supporting_data_flow_node_ids=df_node_ids,
                callee_symbol_id=callee_symbol_id,
                uncertainty_reason=uncertainty_reason,
            )
        )
        return node_id

    def _add_edge(
        self,
        src: str | None,
        dst: str | None,
        kind: ControlFlowEdgeKind,
        *,
        condition: str = "",
        explanation: str = "",
    ) -> None:
        if src is None or dst is None:
            return
        if len(self.edges) >= self.limits.max_edges:
            self.truncated = True
            self.is_complete = False
            return
        edge_id = f"cfe:{self.entry_sym.symbol_id}:{kind.value}:{len(self.edges)}"
        self.edges.append(
            ControlFlowEdge(
                edge_id=edge_id,
                source_node_id=src,
                target_node_id=dst,
                kind=kind,
                condition=condition,
                explanation=explanation,
            )
        )

    def _collect_df_annotations(
        self, sym: IndexedSymbol, line_start: int
    ) -> tuple[list[str], list[str], list[str]]:
        """Return ``(read_ids, mutation_ids, validation_ids)`` for ``(sym, line_start)``."""
        reads: list[str] = []
        muts: list[str] = []
        vals: list[str] = []
        for dfn in self.df_nodes_by_sym_line.get((sym.symbol_id, line_start), []):
            if dfn.state_effect == StateEffectKind.STATE_READ:
                reads.append(dfn.node_id)
                self.state_reads.add(dfn.node_id)
            elif dfn.state_effect == StateEffectKind.STATE_MUTATION:
                muts.append(dfn.node_id)
                self.state_mutations.add(dfn.node_id)
            if dfn.kind == DataFlowNodeKind.VALIDATION:
                vals.append(dfn.node_id)
        return reads, muts, vals

    def build(self) -> ExecutionPathSummary:
        entry_id = self._add_node(
            kind=ControlFlowNodeKind.ENTRY,
            label=f"entry:{self.entry_sym.qualified_name}",
            sym=self.entry_sym,
            expr=self.entry_sym.qualified_name,
            loc=self.entry_sym.location,
        )
        exit_id = self._add_node(
            kind=ControlFlowNodeKind.EXIT,
            label=f"exit:{self.entry_sym.qualified_name}",
            sym=self.entry_sym,
            expr="exit",
            loc=self.entry_sym.location,
        )

        # Include FastAPI Depends() edges as entry-level preconditions if route handler
        curr = entry_id
        for edge in self.call_graph.outgoing_edges(self.entry_sym.symbol_id):
            if edge.relationship_kind == CallRelationshipKind.DEPENDENCY_INJECTION:
                self.supporting_call_edges.add(edge.edge_id)
                dep_nid = self._add_node(
                    kind=ControlFlowNodeKind.VALIDATION,
                    label=f"depends:{edge.call_expression}",
                    sym=self.entry_sym,
                    expr=edge.call_expression,
                    loc=edge.call_site,
                    call_edge_ids=(edge.edge_id,),
                    callee_symbol_id=edge.callee_symbol_id,
                    uncertainty_reason=edge.uncertainty_reason,
                )
                self._add_edge(curr, dep_nid, ControlFlowEdgeKind.SEQUENTIAL, explanation="FastAPI dependency runs before handler body.")
                curr = dep_nid

        parsed = self.parsed_funcs.get(self.entry_sym.symbol_id)
        if parsed is None:
            self.is_complete = False
            self._add_diag(
                ScanIssueSeverity.WARNING,
                "ENTRY_AST_MISSING",
                f"AST not available for entry symbol '{self.entry_sym.qualified_name}'.",
                self.entry_sym.location.relative_path,
                self.entry_sym.location.line_start,
            )
            self._add_edge(curr, exit_id, ControlFlowEdgeKind.UNKNOWN_TRANSITION)
        else:
            sf, source_lines, fn_node = parsed
            tails = self._build_block(
                fn_node.body,
                sym=self.entry_sym,
                sf=sf,
                source_lines=source_lines,
                predecessors=[curr] if curr else [],
                exit_node_id=exit_id,
                branch_depth=0,
                call_depth=0,
                call_stack=frozenset({self.entry_sym.symbol_id}),
                loop_exit_targets=[],
                loop_continue_targets=[],
            )
            for tail in tails:
                self._add_edge(tail, exit_id, ControlFlowEdgeKind.SEQUENTIAL)

        paths = self._derive_paths(entry_id, exit_id)

        summary_payload = _to_json_compatible(
            {
                "entry_symbol_id": self.entry_sym.symbol_id,
                "entry_qualified_name": self.entry_sym.qualified_name,
                "entry_kind": self.entry_kind,
                "route_id": self.route_id,
                "relative_path": self.entry_sym.location.relative_path,
                "nodes": tuple(self.nodes),
                "edges": tuple(self.edges),
                "paths": tuple(paths),
                "branches": tuple(self.branches),
                "raises": tuple(self.raises),
                "early_returns": self.early_returns,
                "state_reads": tuple(sorted(self.state_reads)),
                "state_mutations": tuple(sorted(self.state_mutations)),
                "supporting_call_edge_ids": tuple(sorted(self.supporting_call_edges)),
                "expanded_callee_symbol_ids": tuple(sorted(self.expanded_callees)),
                "diagnostics": tuple(self.diagnostics),
                "is_complete": self.is_complete,
                "truncated": self.truncated,
            }
        )
        summary_sha256 = _compute_sha256(summary_payload)
        summary_id = f"eps:{self.entry_sym.symbol_id}:{self.entry_kind.value}"

        return ExecutionPathSummary(
            summary_id=summary_id,
            entry_symbol_id=self.entry_sym.symbol_id,
            entry_qualified_name=self.entry_sym.qualified_name,
            entry_kind=self.entry_kind,
            route_id=self.route_id,
            relative_path=self.entry_sym.location.relative_path,
            location=self.entry_sym.location,
            nodes=tuple(self.nodes),
            edges=tuple(self.edges),
            paths=tuple(paths),
            branches=tuple(self.branches),
            raises=tuple(self.raises),
            early_returns=self.early_returns,
            state_reads=tuple(sorted(self.state_reads)),
            state_mutations=tuple(sorted(self.state_mutations)),
            supporting_call_edge_ids=tuple(sorted(self.supporting_call_edges)),
            expanded_callee_symbol_ids=tuple(sorted(self.expanded_callees)),
            diagnostics=tuple(self.diagnostics),
            is_complete=self.is_complete,
            truncated=self.truncated,
            summary_sha256=summary_sha256,
        )

    def _connect_all(
        self,
        predecessors: list[str],
        target: str | None,
        kind: ControlFlowEdgeKind = ControlFlowEdgeKind.SEQUENTIAL,
        *,
        condition: str = "",
        explanation: str = "",
    ) -> None:
        if target is None:
            return
        for pred in predecessors:
            self._add_edge(pred, target, kind, condition=condition, explanation=explanation)

    def _extract_stmt_calls(
        self,
        stmt: ast.stmt,
        *,
        sym: IndexedSymbol,
        sf: ScannedFile,
        source_lines: list[str],
        predecessors: list[str],
        exit_node_id: str | None,
        branch_depth: int,
        call_depth: int,
        call_stack: frozenset[str],
        loop_exit_targets: list[list[str]],
        loop_continue_targets: list[str],
    ) -> list[str]:
        calls: list[ast.Call] = []
        stack: list[ast.AST] = list(ast.iter_child_nodes(stmt))
        if isinstance(stmt, ast.If):
            stack = [stmt.test]
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            stack = [stmt.iter]
        elif isinstance(stmt, ast.While):
            stack = [stmt.test]
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            stack = [item.context_expr for item in stmt.items]

        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(node, ast.Call):
                calls.append(node)
            for child in ast.iter_child_nodes(node):
                stack.append(child)

        calls.sort(key=lambda c: (getattr(c, "lineno", 0), getattr(c, "col_offset", 0)))
        curr = predecessors
        for call in calls:
            loc = make_code_location(
                sf.file_record,
                source_lines,
                call,
                max_excerpt_chars=self.scanner_limits.max_excerpt_chars,
            )
            expr_str = format_ast_expr(call, max_chars=self.scanner_limits.max_format_chars)
            call_edges = self.call_edges_by_loc.get(
                (sf.file_record.relative_path, loc.line_start, loc.char_col_start), []
            )
            primary = call_edges[0] if call_edges else None
            if primary is not None:
                self.supporting_call_edges.add(primary.edge_id)

            reads, muts, _ = self._collect_df_annotations(sym, loc.line_start)
            df_ids = tuple(reads + muts)
            node_kind = (
                ControlFlowNodeKind.STATE_MUTATION
                if muts
                else (ControlFlowNodeKind.STATE_READ if reads else ControlFlowNodeKind.FUNCTION_CALL)
            )
            uncertainty = ""
            if primary is not None and primary.classification == ResolutionClassification.UNRESOLVED_DYNAMIC:
                uncertainty = primary.uncertainty_reason
                self.is_complete = False
                self._add_diag(
                    ScanIssueSeverity.WARNING,
                    "UNRESOLVED_CALL_IN_PATH",
                    f"Call '{expr_str}' could not be statically resolved.",
                    sf.file_record.relative_path,
                    loc.line_start,
                )

            call_nid = self._add_node(
                kind=node_kind,
                label=expr_str[:60],
                sym=sym,
                expr=expr_str,
                loc=loc,
                call_edge_ids=(primary.edge_id,) if primary else (),
                df_node_ids=df_ids,
                callee_symbol_id=primary.callee_symbol_id if primary else None,
                uncertainty_reason=uncertainty,
            )
            self._connect_all(curr, call_nid, ControlFlowEdgeKind.SEQUENTIAL)
            curr = [call_nid] if call_nid else curr

            # Bounded interprocedural expansion into resolved callee body
            if (
                call_nid is not None
                and primary is not None
                and primary.classification == ResolutionClassification.INFERRED_STRUCTURAL
                and primary.callee_symbol_id is not None
                and primary.callee_symbol_id in self.parsed_funcs
            ):
                callee_id = primary.callee_symbol_id
                if callee_id in call_stack:
                    self._add_diag(
                        ScanIssueSeverity.WARNING,
                        "RECURSION_CYCLE_CUTOFF",
                        f"Recursive/cyclic call to '{callee_id}' not expanded further.",
                        sf.file_record.relative_path,
                        loc.line_start,
                    )
                elif call_depth >= self.limits.max_interprocedural_depth:
                    self.truncated = True
                    self.is_complete = False
                    self._add_diag(
                        ScanIssueSeverity.WARNING,
                        "INTERPROC_DEPTH_EXCEEDED",
                        f"Interprocedural depth limit ({self.limits.max_interprocedural_depth}) reached.",
                        sf.file_record.relative_path,
                        loc.line_start,
                    )
                elif self.expansions_used >= self.limits.max_function_expansions:
                    self.truncated = True
                    self.is_complete = False
                    self._add_diag(
                        ScanIssueSeverity.WARNING,
                        "FUNCTION_EXPANSION_LIMIT_EXCEEDED",
                        f"Function expansion limit ({self.limits.max_function_expansions}) reached.",
                        sf.file_record.relative_path,
                        loc.line_start,
                    )
                else:
                    self.expansions_used += 1
                    self.expanded_callees.add(callee_id)
                    c_sf, c_lines, c_fn = self.parsed_funcs[callee_id]
                    c_sym = next(s for s in self.index.symbols if s.symbol_id == callee_id)
                    c_entry = self._add_node(
                        kind=ControlFlowNodeKind.ENTRY,
                        label=f"call_entry:{c_sym.qualified_name}",
                        sym=c_sym,
                        expr=c_sym.qualified_name,
                        loc=c_sym.location,
                        call_edge_ids=(primary.edge_id,),
                    )
                    c_exit = self._add_node(
                        kind=ControlFlowNodeKind.MERGE,
                        label=f"call_return:{c_sym.qualified_name}",
                        sym=c_sym,
                        expr=f"return from {c_sym.qualified_name}",
                        loc=loc,
                        call_edge_ids=(primary.edge_id,),
                    )
                    self._add_edge(call_nid, c_entry, ControlFlowEdgeKind.FUNCTION_ENTRY)
                    c_tails = self._build_block(
                        c_fn.body,
                        sym=c_sym,
                        sf=c_sf,
                        source_lines=c_lines,
                        predecessors=[c_entry] if c_entry else [],
                        exit_node_id=c_exit,
                        branch_depth=branch_depth,
                        call_depth=call_depth + 1,
                        call_stack=call_stack | {callee_id},
                        loop_exit_targets=[],
                        loop_continue_targets=[],
                    )
                    for ct in c_tails:
                        self._add_edge(ct, c_exit, ControlFlowEdgeKind.FUNCTION_RETURN)
                    curr = [c_exit] if c_exit else curr

        return curr

    def _build_block(
        self,
        stmts: list[ast.stmt],
        *,
        sym: IndexedSymbol,
        sf: ScannedFile,
        source_lines: list[str],
        predecessors: list[str],
        exit_node_id: str | None,
        branch_depth: int,
        call_depth: int,
        call_stack: frozenset[str],
        loop_exit_targets: list[list[str]],
        loop_continue_targets: list[str],
    ) -> list[str]:
        curr = list(predecessors)
        for stmt in stmts:
            if not curr:
                break
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue

            loc = make_code_location(
                sf.file_record,
                source_lines,
                stmt,
                max_excerpt_chars=self.scanner_limits.max_excerpt_chars,
            )

            if isinstance(stmt, ast.Return):
                curr = self._extract_stmt_calls(
                    stmt,
                    sym=sym,
                    sf=sf,
                    source_lines=source_lines,
                    predecessors=curr,
                    exit_node_id=exit_node_id,
                    branch_depth=branch_depth,
                    call_depth=call_depth,
                    call_stack=call_stack,
                    loop_exit_targets=loop_exit_targets,
                    loop_continue_targets=loop_continue_targets,
                )
                ret_expr = format_ast_expr(
                    stmt.value, max_chars=self.scanner_limits.max_format_chars
                )
                reads, muts, _ = self._collect_df_annotations(sym, loc.line_start)
                ret_nid = self._add_node(
                    kind=ControlFlowNodeKind.RETURN,
                    label=f"return:{ret_expr[:40]}" if ret_expr else "return",
                    sym=sym,
                    expr=ret_expr,
                    loc=loc,
                    df_node_ids=tuple(reads + muts),
                )
                self._connect_all(curr, ret_nid, ControlFlowEdgeKind.SEQUENTIAL)
                if branch_depth > 0:
                    self.early_returns += 1
                self._add_edge(ret_nid, exit_node_id, ControlFlowEdgeKind.EARLY_RETURN)
                curr = []

            elif isinstance(stmt, ast.Raise):
                exc_expr = (
                    format_ast_expr(stmt.exc, max_chars=self.scanner_limits.max_format_chars)
                    if stmt.exc is not None
                    else "reraise"
                )
                self.raises.append(exc_expr)
                raise_nid = self._add_node(
                    kind=ControlFlowNodeKind.RAISE,
                    label=f"raise:{exc_expr[:50]}",
                    sym=sym,
                    expr=exc_expr,
                    loc=loc,
                )
                self._connect_all(curr, raise_nid, ControlFlowEdgeKind.SEQUENTIAL)
                self._add_edge(
                    raise_nid,
                    exit_node_id,
                    ControlFlowEdgeKind.EXCEPTION,
                    explanation=f"Raises {exc_expr}",
                )
                curr = []

            elif isinstance(stmt, ast.Assert):
                test_expr = format_ast_expr(
                    stmt.test, max_chars=self.scanner_limits.max_format_chars
                )
                val_nid = self._add_node(
                    kind=ControlFlowNodeKind.VALIDATION,
                    label=f"assert:{test_expr[:50]}",
                    sym=sym,
                    expr=test_expr,
                    loc=loc,
                )
                self._connect_all(curr, val_nid, ControlFlowEdgeKind.SEQUENTIAL)
                curr = [val_nid] if val_nid else curr

            elif isinstance(stmt, ast.If):
                test_expr = format_ast_expr(
                    stmt.test, max_chars=self.scanner_limits.max_format_chars
                )
                self.branches.append(test_expr)
                reads, muts, vals = self._collect_df_annotations(sym, loc.line_start)
                cond_nid = self._add_node(
                    kind=ControlFlowNodeKind.CONDITION,
                    label=f"if:{test_expr[:50]}",
                    sym=sym,
                    expr=test_expr,
                    loc=loc,
                    df_node_ids=tuple(reads + muts + vals),
                )
                self._connect_all(curr, cond_nid, ControlFlowEdgeKind.SEQUENTIAL)
                if branch_depth >= self.limits.max_branch_depth:
                    self.truncated = True
                    self.is_complete = False
                    self._add_diag(
                        ScanIssueSeverity.WARNING,
                        "BRANCH_DEPTH_EXCEEDED",
                        f"Branch depth limit ({self.limits.max_branch_depth}) reached at '{test_expr}'.",
                        sf.file_record.relative_path,
                        loc.line_start,
                    )
                    curr = [cond_nid] if cond_nid else curr
                    continue

                true_br = self._add_node(
                    kind=ControlFlowNodeKind.BRANCH,
                    label="then",
                    sym=sym,
                    expr=test_expr,
                    loc=loc,
                )
                self._add_edge(
                    cond_nid,
                    true_br,
                    ControlFlowEdgeKind.TRUE_BRANCH,
                    condition=test_expr,
                )
                true_tails = self._build_block(
                    stmt.body,
                    sym=sym,
                    sf=sf,
                    source_lines=source_lines,
                    predecessors=[true_br] if true_br else [],
                    exit_node_id=exit_node_id,
                    branch_depth=branch_depth + 1,
                    call_depth=call_depth,
                    call_stack=call_stack,
                    loop_exit_targets=loop_exit_targets,
                    loop_continue_targets=loop_continue_targets,
                )

                if stmt.orelse:
                    false_br = self._add_node(
                        kind=ControlFlowNodeKind.BRANCH,
                        label="else",
                        sym=sym,
                        expr=f"not ({test_expr})",
                        loc=loc,
                    )
                    self._add_edge(
                        cond_nid,
                        false_br,
                        ControlFlowEdgeKind.FALSE_BRANCH,
                        condition=f"not ({test_expr})",
                    )
                    false_tails = self._build_block(
                        stmt.orelse,
                        sym=sym,
                        sf=sf,
                        source_lines=source_lines,
                        predecessors=[false_br] if false_br else [],
                        exit_node_id=exit_node_id,
                        branch_depth=branch_depth + 1,
                        call_depth=call_depth,
                        call_stack=call_stack,
                        loop_exit_targets=loop_exit_targets,
                        loop_continue_targets=loop_continue_targets,
                    )
                else:
                    false_tails = [cond_nid] if cond_nid else []

                if true_tails or false_tails:
                    merge_nid = self._add_node(
                        kind=ControlFlowNodeKind.MERGE,
                        label="merge",
                        sym=sym,
                        expr="",
                        loc=loc,
                    )
                    self._connect_all(true_tails, merge_nid, ControlFlowEdgeKind.SEQUENTIAL)
                    if stmt.orelse:
                        self._connect_all(false_tails, merge_nid, ControlFlowEdgeKind.SEQUENTIAL)
                    elif cond_nid is not None:
                        self._add_edge(
                            cond_nid,
                            merge_nid,
                            ControlFlowEdgeKind.FALSE_BRANCH,
                            condition=f"not ({test_expr})",
                        )
                    curr = [merge_nid] if merge_nid else []
                else:
                    curr = []

            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                hdr = (
                    format_ast_expr(stmt.test, max_chars=80)
                    if isinstance(stmt, ast.While)
                    else format_ast_expr(stmt.iter, max_chars=80)
                )
                loop_nid = self._add_node(
                    kind=ControlFlowNodeKind.LOOP,
                    label=f"loop:{type(stmt).__name__}:{hdr[:40]}",
                    sym=sym,
                    expr=hdr,
                    loc=loc,
                    uncertainty_reason="Loop modeled conservatively (zero or bounded iterations).",
                )
                self._connect_all(curr, loop_nid, ControlFlowEdgeKind.SEQUENTIAL)
                break_bucket: list[str] = []
                loop_exit_targets.append(break_bucket)
                if loop_nid:
                    loop_continue_targets.append(loop_nid)
                try:
                    body_tails = self._build_block(
                        stmt.body,
                        sym=sym,
                        sf=sf,
                        source_lines=source_lines,
                        predecessors=[loop_nid] if loop_nid else [],
                        exit_node_id=exit_node_id,
                        branch_depth=branch_depth + 1,
                        call_depth=call_depth,
                        call_stack=call_stack,
                        loop_exit_targets=loop_exit_targets,
                        loop_continue_targets=loop_continue_targets,
                    )
                    for bt in body_tails:
                        self._add_edge(
                            bt,
                            loop_nid,
                            ControlFlowEdgeKind.LOOP_BACK,
                            explanation="Bounded loop back-edge.",
                        )
                finally:
                    loop_exit_targets.pop()
                    if loop_nid:
                        loop_continue_targets.pop()
                self._add_diag(
                    ScanIssueSeverity.WARNING,
                    "LOOP_BOUNDED",
                    f"Loop '{type(stmt).__name__}' modeled with bounded iteration assumption.",
                    sf.file_record.relative_path,
                    loc.line_start,
                )
                merge_nid = self._add_node(
                    kind=ControlFlowNodeKind.MERGE,
                    label="loop_exit",
                    sym=sym,
                    expr="",
                    loc=loc,
                )
                if loop_nid:
                    self._add_edge(loop_nid, merge_nid, ControlFlowEdgeKind.FALSE_BRANCH, explanation="Zero-iteration or loop exit.")
                self._connect_all(break_bucket, merge_nid, ControlFlowEdgeKind.SEQUENTIAL)
                curr = [merge_nid] if merge_nid else []

            elif isinstance(stmt, ast.Break):
                if loop_exit_targets and curr:
                    loop_exit_targets[-1].extend(curr)
                curr = []

            elif isinstance(stmt, ast.Continue):
                if loop_continue_targets:
                    self._connect_all(
                        curr,
                        loop_continue_targets[-1],
                        ControlFlowEdgeKind.LOOP_BACK,
                        explanation="continue jumps to loop header.",
                    )
                curr = []

            elif isinstance(stmt, ast.Try):
                try_tails = self._build_block(
                    stmt.body,
                    sym=sym,
                    sf=sf,
                    source_lines=source_lines,
                    predecessors=curr,
                    exit_node_id=exit_node_id,
                    branch_depth=branch_depth + 1,
                    call_depth=call_depth,
                    call_stack=call_stack,
                    loop_exit_targets=loop_exit_targets,
                    loop_continue_targets=loop_continue_targets,
                )
                handler_tails: list[str] = []
                for handler in stmt.handlers:
                    exc_type = (
                        format_ast_expr(handler.type, max_chars=40)
                        if handler.type is not None
                        else "BaseException"
                    )
                    h_nid = self._add_node(
                        kind=ControlFlowNodeKind.EXCEPTION_HANDLER,
                        label=f"except:{exc_type}",
                        sym=sym,
                        expr=exc_type,
                        loc=loc,
                        uncertainty_reason="Conservative exception handler transition.",
                    )
                    self._connect_all(curr, h_nid, ControlFlowEdgeKind.EXCEPTION, condition=exc_type)
                    handler_tails.extend(
                        self._build_block(
                            handler.body,
                            sym=sym,
                            sf=sf,
                            source_lines=source_lines,
                            predecessors=[h_nid] if h_nid else [],
                            exit_node_id=exit_node_id,
                            branch_depth=branch_depth + 1,
                            call_depth=call_depth,
                            call_stack=call_stack,
                            loop_exit_targets=loop_exit_targets,
                            loop_continue_targets=loop_continue_targets,
                        )
                    )
                combined = try_tails + handler_tails
                if stmt.orelse:
                    combined = self._build_block(
                        stmt.orelse,
                        sym=sym,
                        sf=sf,
                        source_lines=source_lines,
                        predecessors=try_tails,
                        exit_node_id=exit_node_id,
                        branch_depth=branch_depth + 1,
                        call_depth=call_depth,
                        call_stack=call_stack,
                        loop_exit_targets=loop_exit_targets,
                        loop_continue_targets=loop_continue_targets,
                    ) + handler_tails
                if stmt.finalbody:
                    combined = self._build_block(
                        stmt.finalbody,
                        sym=sym,
                        sf=sf,
                        source_lines=source_lines,
                        predecessors=combined or curr,
                        exit_node_id=exit_node_id,
                        branch_depth=branch_depth + 1,
                        call_depth=call_depth,
                        call_stack=call_stack,
                        loop_exit_targets=loop_exit_targets,
                        loop_continue_targets=loop_continue_targets,
                    )
                curr = combined

            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                curr = self._extract_stmt_calls(
                    stmt,
                    sym=sym,
                    sf=sf,
                    source_lines=source_lines,
                    predecessors=curr,
                    exit_node_id=exit_node_id,
                    branch_depth=branch_depth,
                    call_depth=call_depth,
                    call_stack=call_stack,
                    loop_exit_targets=loop_exit_targets,
                    loop_continue_targets=loop_continue_targets,
                )
                curr = self._build_block(
                    stmt.body,
                    sym=sym,
                    sf=sf,
                    source_lines=source_lines,
                    predecessors=curr,
                    exit_node_id=exit_node_id,
                    branch_depth=branch_depth,
                    call_depth=call_depth,
                    call_stack=call_stack,
                    loop_exit_targets=loop_exit_targets,
                    loop_continue_targets=loop_continue_targets,
                )

            elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete, ast.Expr)):
                curr = self._extract_stmt_calls(
                    stmt,
                    sym=sym,
                    sf=sf,
                    source_lines=source_lines,
                    predecessors=curr,
                    exit_node_id=exit_node_id,
                    branch_depth=branch_depth,
                    call_depth=call_depth,
                    call_stack=call_stack,
                    loop_exit_targets=loop_exit_targets,
                    loop_continue_targets=loop_continue_targets,
                )
                reads, muts, _ = self._collect_df_annotations(sym, loc.line_start)
                if muts:
                    m_nid = self._add_node(
                        kind=ControlFlowNodeKind.STATE_MUTATION,
                        label="state_mutation",
                        sym=sym,
                        expr=format_ast_expr(
                            getattr(stmt, "target", None) or getattr(stmt, "value", None),
                            max_chars=80,
                        ),
                        loc=loc,
                        df_node_ids=tuple(muts),
                    )
                    self._connect_all(curr, m_nid, ControlFlowEdgeKind.SEQUENTIAL)
                    curr = [m_nid] if m_nid else curr
                elif reads:
                    r_nid = self._add_node(
                        kind=ControlFlowNodeKind.STATE_READ,
                        label="state_read",
                        sym=sym,
                        expr=format_ast_expr(
                            getattr(stmt, "value", None),
                            max_chars=80,
                        ),
                        loc=loc,
                        df_node_ids=tuple(reads),
                    )
                    self._connect_all(curr, r_nid, ControlFlowEdgeKind.SEQUENTIAL)
                    curr = [r_nid] if r_nid else curr
            elif isinstance(stmt, ast.Pass):
                continue
            else:
                unk_nid = self._add_node(
                    kind=ControlFlowNodeKind.UNKNOWN_OPERATION,
                    label=type(stmt).__name__,
                    sym=sym,
                    expr=type(stmt).__name__,
                    loc=loc,
                    uncertainty_reason=f"Unsupported statement kind '{type(stmt).__name__}'.",
                )
                self._connect_all(curr, unk_nid, ControlFlowEdgeKind.UNKNOWN_TRANSITION)
                curr = [unk_nid] if unk_nid else curr

        return curr

    def _derive_paths(self, entry_id: str | None, exit_id: str | None) -> list[ExecutionPath]:
        if entry_id is None:
            return []
        node_by_id = {n.node_id: n for n in self.nodes}
        out_edges: dict[str, list[ControlFlowEdge]] = {}
        for edge in self.edges:
            out_edges.setdefault(edge.source_node_id, []).append(edge)

        paths: list[ExecutionPath] = []
        # Deterministic bounded DFS avoiding LOOP_BACK cycles
        stack: list[tuple[str, tuple[str, ...], tuple[str, ...], bool]] = [
            (entry_id, (entry_id,), (), False)
        ]
        while stack and len(paths) < self.limits.max_paths_per_entry:
            curr_id, trail, decisions, hit_limit = stack.pop()
            nexts = [e for e in out_edges.get(curr_id, []) if e.kind != ControlFlowEdgeKind.LOOP_BACK]
            if curr_id == exit_id or not nexts:
                last_node = node_by_id.get(trail[-2] if len(trail) >= 2 and curr_id == exit_id else trail[-1])
                if hit_limit:
                    term = TerminationKind.TRUNCATED
                    reason = "Path traversal reached local depth/cycle limit."
                elif last_node is not None and last_node.kind == ControlFlowNodeKind.RAISE:
                    term = TerminationKind.EXCEPTION_RAISE
                    reason = f"Terminates with exception: {last_node.expression}"
                elif last_node is not None and last_node.kind == ControlFlowNodeKind.RETURN:
                    term = TerminationKind.EARLY_RETURN
                    reason = f"Returns: {last_node.expression}"
                elif curr_id == exit_id:
                    term = TerminationKind.NORMAL_EXIT
                    reason = "Reaches normal exit."
                else:
                    term = TerminationKind.UNKNOWN
                    reason = "Path ended without explicit exit."

                kinds = {node_by_id[nid].kind for nid in trail if nid in node_by_id}
                paths.append(
                    ExecutionPath(
                        path_id=f"ep:{self.entry_sym.symbol_id}:{len(paths)}",
                        entry_symbol_id=self.entry_sym.symbol_id,
                        node_ids=trail,
                        branch_decisions=decisions,
                        termination=term,
                        termination_reason=reason,
                        has_state_read=ControlFlowNodeKind.STATE_READ in kinds,
                        has_state_mutation=ControlFlowNodeKind.STATE_MUTATION in kinds,
                        has_validation=ControlFlowNodeKind.VALIDATION in kinds,
                        diagnostic_codes=tuple(sorted({d.code for d in self.diagnostics})),
                        is_complete=not hit_limit and self.is_complete,
                    )
                )
                continue

            if len(trail) > 200:
                self.truncated = True
                self.is_complete = False
                stack.append((exit_id or curr_id, trail, decisions, True))
                continue

            for edge in reversed(nexts):
                if edge.target_node_id in trail:
                    continue
                new_decisions = decisions + (edge.condition,) if edge.condition else decisions
                stack.append((edge.target_node_id, trail + (edge.target_node_id,), new_decisions, False))

        if stack and len(paths) >= self.limits.max_paths_per_entry:
            self.truncated = True
            self.is_complete = False
            self._add_diag(
                ScanIssueSeverity.WARNING,
                "MAX_PATHS_PER_ENTRY_EXCEEDED",
                f"Representative path cap ({self.limits.max_paths_per_entry}) reached for '{self.entry_sym.qualified_name}'.",
                self.entry_sym.location.relative_path,
                self.entry_sym.location.line_start,
            )

        return paths


def build_execution_paths(
    index: CodebaseIndex,
    call_graph: CallGraph,
    data_flow: DataFlowGraph,
    root_path: str | Path,
    *,
    entry_symbol_ids: tuple[str, ...] | None = None,
    limits: ScannerLimits | None = None,
    path_limits: ExecutionPathLimits | None = None,
) -> ExecutionPathReport:
    """Build bounded control-flow graphs and representative paths (M10.5)."""
    if not isinstance(index, CodebaseIndex):
        raise ValueError("index must be a CodebaseIndex instance.")
    if not isinstance(call_graph, CallGraph):
        raise ValueError("call_graph must be a CallGraph instance.")
    if not isinstance(data_flow, DataFlowGraph):
        raise ValueError("data_flow must be a DataFlowGraph instance.")

    active_scanner_limits = limits if limits is not None else ScannerLimits()
    active_path_limits = path_limits if path_limits is not None else ExecutionPathLimits()

    scan_res = scan_project(root_path, limits=active_scanner_limits)
    scanned_by_path: dict[str, ScannedFile] = {
        sf.file_record.relative_path: sf for sf in scan_res.scanned_files
    }

    parsed_funcs: dict[
        str, tuple[ScannedFile, list[str], ast.FunctionDef | ast.AsyncFunctionDef]
    ] = {}
    for mod in index.modules:
        if mod.parse_status != "PARSED":
            continue
        sf = scanned_by_path.get(mod.relative_path)
        if sf is None or sf.file_record.file_sha256 != mod.file_sha256:
            continue
        try:
            tree = ast.parse(sf.source_text, filename=mod.relative_path, type_comments=False)
        except (SyntaxError, RecursionError, ValueError):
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
            if sym is not None:
                parsed_funcs[sym.symbol_id] = (sf, source_lines, node)

    sym_by_id = {s.symbol_id: s for s in index.symbols}
    routes_by_handler = {rt.handler_symbol_id: rt.route_id for rt in index.routes}
    dep_targets = {
        e.callee_symbol_id
        for e in call_graph.edges
        if e.relationship_kind == CallRelationshipKind.DEPENDENCY_INJECTION and e.callee_symbol_id
    }
    factory_ids = {
        e.caller_symbol_id
        for e in call_graph.edges
        if e.relationship_kind
        in {CallRelationshipKind.FRAMEWORK_ROUTE_BINDING, CallRelationshipKind.ROUTER_REGISTRATION}
    }

    entries: list[tuple[IndexedSymbol, EntryPointKind, str | None]] = []
    if entry_symbol_ids is not None:
        for sid in entry_symbol_ids:
            sym = sym_by_id.get(sid)
            if sym is None:
                continue
            kind = (
                EntryPointKind.ROUTE_HANDLER
                if sid in routes_by_handler
                else (
                    EntryPointKind.DEPENDENCY_FUNCTION
                    if sid in dep_targets
                    else (
                        EntryPointKind.APPLICATION_FACTORY
                        if sid in factory_ids
                        else EntryPointKind.CALLABLE
                    )
                )
            )
            entries.append((sym, kind, routes_by_handler.get(sid)))
    else:
        for sid, route_id in sorted(routes_by_handler.items()):
            sym = sym_by_id.get(sid)
            if sym is not None:
                entries.append((sym, EntryPointKind.ROUTE_HANDLER, route_id))
        for sid in sorted(dep_targets):
            if sid in routes_by_handler:
                continue
            sym = sym_by_id.get(sid)
            if sym is not None:
                entries.append((sym, EntryPointKind.DEPENDENCY_FUNCTION, None))
        for sid in sorted(factory_ids):
            if sid in routes_by_handler or sid in dep_targets:
                continue
            sym = sym_by_id.get(sid)
            if sym is not None:
                entries.append((sym, EntryPointKind.APPLICATION_FACTORY, None))

    summaries: list[ExecutionPathSummary] = []
    all_diags: list[ExecutionPathDiagnostic] = []
    truncated = index.truncated or call_graph.truncated or data_flow.truncated or scan_res.truncated
    is_complete = scan_res.snapshot_consistent and not truncated

    for sym, kind, route_id in entries:
        builder = _CFGBuilder(
            entry_sym=sym,
            entry_kind=kind,
            route_id=route_id,
            index=index,
            call_graph=call_graph,
            data_flow=data_flow,
            parsed_funcs=parsed_funcs,
            scanner_limits=active_scanner_limits,
            path_limits=active_path_limits,
        )
        summary = builder.build()
        summaries.append(summary)
        all_diags.extend(summary.diagnostics)
        if summary.truncated:
            truncated = True
        if not summary.is_complete:
            is_complete = False

    summaries.sort(key=lambda s: (s.relative_path, s.location.line_start, s.entry_qualified_name))
    all_diags.sort(key=lambda d: (d.relative_path, d.line or 0, d.code, d.message))

    total_nodes = sum(len(s.nodes) for s in summaries)
    total_edges = sum(len(s.edges) for s in summaries)
    total_paths = sum(len(s.paths) for s in summaries)

    preliminary = _to_json_compatible(
        {
            "schema_version": EXEC_PATHS_VERSION,
            "index_sha256": index.index_sha256,
            "graph_sha256": call_graph.graph_sha256,
            "data_flow_sha256": data_flow.data_flow_sha256,
            "limits": active_path_limits,
            "summaries": tuple(summaries),
            "diagnostics": tuple(all_diags),
            "total_nodes": total_nodes,
            "total_edges": total_edges,
            "total_paths": total_paths,
            "is_complete": is_complete,
            "truncated": truncated,
        }
    )
    report_sha256 = _compute_sha256(preliminary)

    return ExecutionPathReport(
        schema_version=EXEC_PATHS_VERSION,
        index_sha256=index.index_sha256,
        graph_sha256=call_graph.graph_sha256,
        data_flow_sha256=data_flow.data_flow_sha256,
        limits=active_path_limits,
        summaries=tuple(summaries),
        diagnostics=tuple(all_diags),
        total_nodes=total_nodes,
        total_edges=total_edges,
        total_paths=total_paths,
        is_complete=is_complete,
        truncated=truncated,
        report_sha256=report_sha256,
    )
