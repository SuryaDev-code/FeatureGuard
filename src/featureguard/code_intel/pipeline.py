"""End-to-end static Code Intelligence pipeline for FeatureGuard (M5.4 / M10.7)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from featureguard.code_intel.ast_extractor import extract_ast_evidence
from featureguard.code_intel.call_graph import CallGraph, build_call_graph
from featureguard.code_intel.config import (
    CallGraphLimits,
    DataFlowLimits,
    EvidenceMappingLimits,
    ExecutionPathLimits,
    IndexLimits,
    ScannerLimits,
)
from featureguard.code_intel.data_flow import DataFlowGraph, build_data_flow_graph
from featureguard.code_intel.evidence_mapper import (
    EvidenceMappingReport,
    map_requirements_to_code_evidence,
)
from featureguard.code_intel.exec_paths import ExecutionPathReport, build_execution_paths
from featureguard.code_intel.framework_routes import extract_framework_routes
from featureguard.code_intel.index import CodebaseIndex, build_codebase_index
from featureguard.code_intel.models import CodeEvidence, TraceabilityLink
from featureguard.code_intel.scanner import scan_project
from featureguard.code_intel.traceability import suggest_traceability
from featureguard.oracle.models import VerificationReport
from featureguard.requirements.models import ExpectedBehaviourSpec

DEEP_PIPELINE_VERSION = "1.0"


@dataclass(frozen=True)
class CodeAnalysisResult:
    """Combined immutable result of codebase analysis and optional advisory traceability."""

    evidence: CodeEvidence
    traceability_links: tuple[TraceabilityLink, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.evidence, CodeEvidence):
            raise ValueError("evidence must be a CodeEvidence instance.")
        if not isinstance(self.traceability_links, tuple):
            raise ValueError("traceability_links must be a tuple.")


@dataclass(frozen=True)
class DeepCodeAnalysisResult:
    """Combined immutable result of M5 + M10.2–M10.6 static analysis (strictly advisory)."""

    pipeline_version: str
    shallow_result: CodeAnalysisResult
    codebase_index: CodebaseIndex
    call_graph: CallGraph
    data_flow: DataFlowGraph
    exec_paths: ExecutionPathReport
    evidence_mapping: EvidenceMappingReport | None
    diagnostics: tuple[str, ...]
    is_complete: bool
    truncated: bool
    upstream_fingerprints: dict[str, str]
    pipeline_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable, versioned dictionary representation."""
        return {
            "pipeline_version": self.pipeline_version,
            "advisory": True,
            "is_complete": self.is_complete,
            "truncated": self.truncated,
            "upstream_fingerprints": dict(self.upstream_fingerprints),
            "pipeline_sha256": self.pipeline_sha256,
            "diagnostics": list(self.diagnostics),
            "shallow_summary": {
                "root_label": self.shallow_result.evidence.root_label,
                "files": len(self.shallow_result.evidence.files),
                "symbols": len(self.shallow_result.evidence.symbols),
                "routes": len(self.shallow_result.evidence.routes),
                "schemas": len(self.shallow_result.evidence.schemas),
                "traceability_links": len(self.shallow_result.traceability_links),
                "truncated": self.shallow_result.evidence.truncated,
                "snapshot_consistent": self.shallow_result.evidence.snapshot_consistent,
            },
            "codebase_index": self.codebase_index.to_dict(),
            "call_graph": self.call_graph.to_dict(),
            "data_flow": self.data_flow.to_dict(),
            "exec_paths": self.exec_paths.to_dict(),
            "evidence_mapping": (
                self.evidence_mapping.to_dict() if self.evidence_mapping is not None else None
            ),
        }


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


def analyze_codebase(
    root_path: str | Path,
    limits: ScannerLimits | None = None,
) -> CodeEvidence:
    """Run defensive scanning, AST extraction, and framework route recognition."""
    scan_res = scan_project(root_path, limits=limits)
    ast_res = extract_ast_evidence(scan_res, limits=limits)
    route_res = extract_framework_routes(ast_res, limits=limits)

    combined_issues = ast_res.issues + route_res.issues
    return CodeEvidence(
        root_label=scan_res.root_label,
        files=tuple(sf.file_record for sf in scan_res.scanned_files),
        symbols=ast_res.symbols,
        schemas=ast_res.schemas,
        routes=route_res.routes,
        dependencies=ast_res.dependencies,
        issues=combined_issues,
        truncated=scan_res.truncated,
        snapshot_consistent=scan_res.snapshot_consistent,
    )


def analyze_codebase_with_traceability(
    root_path: str | Path,
    spec: ExpectedBehaviourSpec | None = None,
    limits: ScannerLimits | None = None,
) -> CodeAnalysisResult:
    """Run analyze_codebase and optionally generate advisory TraceabilityLinks."""
    evidence = analyze_codebase(root_path, limits=limits)
    links = suggest_traceability(spec, evidence) if spec is not None else ()
    return CodeAnalysisResult(evidence=evidence, traceability_links=links)


def analyze_codebase_deep(
    root_path: str | Path,
    *,
    spec: ExpectedBehaviourSpec | None = None,
    limits: ScannerLimits | None = None,
    index_limits: IndexLimits | None = None,
    graph_limits: CallGraphLimits | None = None,
    flow_limits: DataFlowLimits | None = None,
    path_limits: ExecutionPathLimits | None = None,
    mapping_limits: EvidenceMappingLimits | None = None,
    verification_report: VerificationReport | None = None,
) -> DeepCodeAnalysisResult:
    """Run M5 + M10.2–M10.6 static analysis pipeline (strictly advisory).

    M4 remains the sole authority for verification verdicts. Static findings
    never declare a requirement ``IMPLEMENTED`` or ``RUNTIME_CONFIRMED``.
    """
    shallow = analyze_codebase_with_traceability(root_path, spec=spec, limits=limits)
    index = build_codebase_index(root_path, limits=limits, index_limits=index_limits)
    call_graph = build_call_graph(index, root_path, limits=limits, graph_limits=graph_limits)
    data_flow = build_data_flow_graph(
        index, call_graph, root_path, limits=limits, flow_limits=flow_limits
    )
    exec_paths = build_execution_paths(
        index, call_graph, data_flow, root_path, limits=limits, path_limits=path_limits
    )

    evidence_mapping: EvidenceMappingReport | None = None
    if spec is not None:
        evidence_mapping = map_requirements_to_code_evidence(
            spec,
            index,
            call_graph,
            data_flow,
            exec_paths,
            traceability_links=shallow.traceability_links,
            verification_report=verification_report,
            mapping_limits=mapping_limits,
        )

    truncated = (
        shallow.evidence.truncated
        or index.truncated
        or call_graph.truncated
        or data_flow.truncated
        or exec_paths.truncated
        or (evidence_mapping.truncated if evidence_mapping is not None else False)
    )
    is_complete = (
        shallow.evidence.snapshot_consistent
        and index.snapshot_consistent
        and call_graph.is_complete
        and data_flow.is_complete
        and exec_paths.is_complete
        and (evidence_mapping.is_complete if evidence_mapping is not None else True)
        and not truncated
    )

    diagnostics: list[str] = []
    if truncated:
        diagnostics.append("One or more analysis stages were truncated by resource limits.")
    if not is_complete:
        diagnostics.append("Deep analysis is incomplete; partial structural evidence returned.")
    if spec is None:
        diagnostics.append(
            "No ExpectedBehaviourSpec provided; requirement-to-code evidence mapping skipped."
        )
    if verification_report is None:
        diagnostics.append(
            "No M4 VerificationReport attached; runtime verification status is unavailable."
        )

    upstream_fingerprints = {
        "index_sha256": index.index_sha256,
        "graph_sha256": call_graph.graph_sha256,
        "data_flow_sha256": data_flow.data_flow_sha256,
        "exec_paths_sha256": exec_paths.report_sha256,
        "evidence_mapping_sha256": (
            evidence_mapping.report_sha256 if evidence_mapping is not None else ""
        ),
    }

    pipeline_sha256 = _compute_sha256(
        _to_json_compatible(
            {
                "pipeline_version": DEEP_PIPELINE_VERSION,
                "upstream_fingerprints": upstream_fingerprints,
                "diagnostics": tuple(diagnostics),
                "is_complete": is_complete,
                "truncated": truncated,
            }
        )
    )

    return DeepCodeAnalysisResult(
        pipeline_version=DEEP_PIPELINE_VERSION,
        shallow_result=shallow,
        codebase_index=index,
        call_graph=call_graph,
        data_flow=data_flow,
        exec_paths=exec_paths,
        evidence_mapping=evidence_mapping,
        diagnostics=tuple(diagnostics),
        is_complete=is_complete,
        truncated=truncated,
        upstream_fingerprints=upstream_fingerprints,
        pipeline_sha256=pipeline_sha256,
    )


def render_deep_analysis_markdown(result: DeepCodeAnalysisResult) -> str:
    """Render a developer-facing, strictly advisory Markdown report for deep code analysis."""
    lines: list[str] = [
        "# FeatureGuard Deep Code Intelligence Report (Advisory)",
        "",
        "> Static structural analysis is strictly advisory. It never confirms runtime behaviour",
        "> or overrides M4 Independent Verification Oracle verdicts.",
        "",
        "## 1. Executive Summary",
        f"- Pipeline version: `{result.pipeline_version}`",
        f"- Pipeline fingerprint: `{result.pipeline_sha256}`",
        f"- Indexed modules: {len(result.codebase_index.modules)}",
        f"- Indexed symbols: {len(result.codebase_index.symbols)}",
        f"- Indexed routes: {len(result.codebase_index.routes)}",
        f"- Call graph edges: {len(result.call_graph.edges)} (resolved={result.call_graph.resolved_edge_count}, unresolved={result.call_graph.unresolved_edge_count})",
        f"- Data-flow nodes/edges: {len(result.data_flow.nodes)} / {len(result.data_flow.edges)}",
        f"- Execution-path summaries/paths: {len(result.exec_paths.summaries)} / {result.exec_paths.total_paths}",
        "",
        "## 2. Overall Analysis Completeness",
        f"- Complete: `{result.is_complete}`",
        f"- Truncated: `{result.truncated}`",
        "",
        "## 3. Requirements and Their Evidence",
    ]
    if result.evidence_mapping is None:
        lines.append("_No requirement specification was supplied for evidence mapping._")
    else:
        for assessment in result.evidence_mapping.assessments:
            lines.append(
                f"### {assessment.requirement_id}: {assessment.title}"
            )
            lines.append(f"- Highest static evidence tier: `{assessment.highest_static_tier.value}`")
            lines.append(f"- Requirement status: `{assessment.requirement_status.value}`")
            lines.append(f"- Evidence items: {len(assessment.evidence_items)}")
            if assessment.runtime_verdict_ref is not None:
                lines.append(
                    f"- M4 Runtime Verdict (authoritative): `{assessment.runtime_verdict_ref.verdict.value}` "
                    f"(`{assessment.runtime_verdict_ref.implementation_status.value}`)"
                )
            else:
                lines.append("- M4 Runtime Verdict: _unavailable_")
            if assessment.gaps:
                lines.append("- Gaps:")
                for gap in assessment.gaps:
                    lines.append(f"  - `{gap.kind.value}`: {gap.message}")
            lines.append("")

    lines.extend(
        [
            "## 4. State Reads and Mutations",
            f"- State reads detected (static): {result.data_flow.state_read_count}",
            f"- State mutations detected (static): {result.data_flow.state_mutation_count}",
            f"- Validation checks detected (static): {result.data_flow.validation_check_count}",
            "",
            "## 5. Limitations and Warnings",
        ]
    )
    if result.diagnostics:
        for diag in result.diagnostics:
            lines.append(f"- {diag}")
    else:
        lines.append("- None recorded.")
    lines.append("")
    return "\n".join(lines)
