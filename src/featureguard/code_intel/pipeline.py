"""End-to-end static Code Intelligence pipeline for FeatureGuard (M5.4)."""

from dataclasses import dataclass
from pathlib import Path

from featureguard.code_intel.ast_extractor import extract_ast_evidence
from featureguard.code_intel.config import ScannerLimits
from featureguard.code_intel.framework_routes import extract_framework_routes
from featureguard.code_intel.models import CodeEvidence, TraceabilityLink
from featureguard.code_intel.scanner import scan_project
from featureguard.code_intel.traceability import suggest_traceability
from featureguard.requirements.models import ExpectedBehaviourSpec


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
