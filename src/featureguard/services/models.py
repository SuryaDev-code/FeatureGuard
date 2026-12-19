"""Immutable result contracts for FeatureGuard Application Services (M8.2)."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType

from featureguard.code_intel.pipeline import CodeAnalysisResult
from featureguard.explainer.models import ExplanationResult
from featureguard.llm.base import ProviderHealthResult
from featureguard.oracle.models import VerificationReport
from featureguard.orchestrator import (
    OrchestrationDiagnostic,
    ProviderHealthSummary,
    StageSummary,
    WorkflowStatus,
)
from featureguard.requirements.analyzer import RequirementAnalysisMetadata
from featureguard.requirements.models import ExpectedBehaviourSpec
from featureguard.stateflow.enrichment import (
    ApprovalVerificationResult,
    ModelApprovalRecord,
    StateModelEnrichmentResult,
)
from featureguard.stateflow.validator import StateModelValidationResult


DOMAIN_SERIALIZATION_VERSION = "1.0"


@dataclass(frozen=True)
class RequirementAnalysisServiceResult:
    """Result of RequirementReviewService.analyze_requirements."""

    spec_name: str
    spec: ExpectedBehaviourSpec
    metadata: RequirementAnalysisMetadata | None
    clarification_needed: bool
    unresolved_requirement_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class CandidateModelServiceResult:
    """Result of ModelReviewService candidate generation or modification."""

    candidate_name: str
    result: StateModelEnrichmentResult
    validation: StateModelValidationResult | None


@dataclass(frozen=True)
class ApprovalServiceResult:
    """Result of ModelReviewService.approve_candidate."""

    approval_name: str
    record: ModelApprovalRecord
    verification: ApprovalVerificationResult


@dataclass(frozen=True)
class RunRecord:
    """Persisted verification run record separating M4 report from M7.5B explanation."""

    workflow_id: str
    project_id: str
    status: WorkflowStatus
    spec_id: str | None = None
    spec_hashes: tuple[str, str] | None = None
    candidate_id: str | None = None
    candidate_version: int | None = None
    approval_fingerprint: str | None = None
    model_approval_verified: bool | None = None
    provider_health_summaries: tuple[ProviderHealthSummary, ...] = ()
    stage_summaries: tuple[StageSummary, ...] = ()
    verification_report: VerificationReport | None = None
    explanation_requested: bool = False
    explanation_result: ExplanationResult | None = None
    diagnostics: tuple[OrchestrationDiagnostic, ...] = ()
    recorded_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    schema_version: str = DOMAIN_SERIALIZATION_VERSION
    candidate_config_name: str | None = None
    candidate_config_fingerprint: str | None = None
    assertion_meta_ref: str | None = None
    assertion_meta_sha256: str | None = None


@dataclass(frozen=True)
class CandidateValidationResult:
    """Secret-safe validation summary for a CandidateConfig."""

    candidate_name: str
    is_valid: bool
    config_fingerprint: str
    spec_linked: bool
    spec_exists: bool | None
    env_checked: bool
    env_statuses: tuple[tuple[str, str, str], ...] = ()
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class DoctorCheckItem:
    """Single diagnostic check reported by DoctorService."""

    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class DoctorReport:
    """Secret-safe operational and workspace diagnostic summary."""

    healthy: bool
    python_version: str
    featureguard_version: str
    supported_schemas: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    project_valid: bool | None = None
    provider_health: ProviderHealthResult | None = None
    checks: tuple[DoctorCheckItem, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "supported_schemas", MappingProxyType(dict(self.supported_schemas))
        )


@dataclass(frozen=True)
class ConfigShowResult:
    """Secret-safe effective configuration and source attribution."""

    global_config_path: str
    global_config_exists: bool
    project_config_path: str | None
    project_config_exists: bool
    precedence: tuple[str, ...]
    effective_values: Mapping[str, object] = field(
        default_factory=lambda: MappingProxyType({})
    )
    value_sources: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "effective_values", MappingProxyType(dict(self.effective_values))
        )
        object.__setattr__(
            self, "value_sources", MappingProxyType(dict(self.value_sources))
        )


@dataclass(frozen=True)
class ConfigValidationIssue:
    """Single configuration validation issue with source attribution."""

    source: str
    code: str
    message: str


@dataclass(frozen=True)
class ConfigValidationResult:
    """Result of validating global and optional project configuration."""

    is_valid: bool
    global_config_path: str
    global_config_exists: bool
    project_config_path: str | None
    project_config_exists: bool
    issues: tuple[ConfigValidationIssue, ...] = ()


@dataclass(frozen=True)
class CodeIntelServiceResult:
    """Immutable, strictly advisory result of CodeIntelService analysis or retrieval."""

    analysis_id: str
    source_root_label: str
    analyzed_at: datetime
    result: CodeAnalysisResult
    spec_name: str | None = None
    spec_id: str | None = None
    unmapped_requirement_ids: tuple[str, ...] = ()
    saved_artifact_name: str | None = None
    from_cache: bool = False
    schema_version: str = DOMAIN_SERIALIZATION_VERSION
