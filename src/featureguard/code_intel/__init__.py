"""Static Code Intelligence configuration, domain models, and defensive scanner."""

from featureguard.code_intel.ast_extractor import (
    ASTExtractionResult,
    extract_ast_evidence,
)
from featureguard.code_intel.config import ScannerLimits
from featureguard.code_intel.framework_routes import (
    RouteExtractionResult,
    extract_framework_routes,
)
from featureguard.code_intel.pipeline import (
    CodeAnalysisResult,
    analyze_codebase,
    analyze_codebase_with_traceability,
)
from featureguard.code_intel.traceability import suggest_traceability
from featureguard.code_intel.models import (
    CodeEvidence,
    CodeLocation,
    DependencyEdge,
    DependencyKind,
    EvidenceOrigin,
    FieldRequiredness,
    FileRecord,
    FrameworkKind,
    MatchStrength,
    RouteEvidence,
    ScanIssue,
    ScanIssueSeverity,
    SchemaEvidence,
    SchemaField,
    SymbolEvidence,
    SymbolKind,
    TraceabilityLink,
)
from featureguard.code_intel.scanner import (
    CodeScanError,
    ScannedFile,
    ScanResult,
    scan_project,
)

__all__ = [
    "ASTExtractionResult",
    "CodeAnalysisResult",
    "CodeEvidence",
    "CodeLocation",
    "CodeScanError",
    "DependencyEdge",
    "DependencyKind",
    "EvidenceOrigin",
    "FieldRequiredness",
    "FileRecord",
    "FrameworkKind",
    "MatchStrength",
    "RouteEvidence",
    "RouteExtractionResult",
    "ScanIssue",
    "ScanIssueSeverity",
    "ScanResult",
    "ScannedFile",
    "ScannerLimits",
    "SchemaEvidence",
    "SchemaField",
    "SymbolEvidence",
    "SymbolKind",
    "TraceabilityLink",
    "analyze_codebase",
    "analyze_codebase_with_traceability",
    "extract_ast_evidence",
    "extract_framework_routes",
    "scan_project",
    "suggest_traceability",
]
