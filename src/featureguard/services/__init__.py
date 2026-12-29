"""Framework-agnostic Application Service Layer for FeatureGuard (M8.2)."""

from featureguard.services.candidate_service import CandidateService
from featureguard.services.code_intel_service import CodeIntelService
from featureguard.services.doctor_service import DoctorService
from featureguard.services.errors import (
    ServiceApprovalError,
    ServiceError,
    ServiceExecutionError,
    ServiceNotFoundError,
    ServiceSerializationError,
    ServiceValidationError,
)
from featureguard.services.model_service import ModelReviewService
from featureguard.services.models import (
    ApprovalServiceResult,
    CandidateModelServiceResult,
    CandidateValidationResult,
    CodeIntelServiceResult,
    ConfigShowResult,
    ConfigValidationIssue,
    ConfigValidationResult,
    DOMAIN_SERIALIZATION_VERSION,
    DoctorCheckItem,
    DoctorReport,
    RequirementAnalysisServiceResult,
    RunRecord,
)
from featureguard.services.project_service import ProjectService
from featureguard.services.report_service import ReportService
from featureguard.services.requirement_service import RequirementReviewService
from featureguard.services.serialization import (
    deserialize_action_bindings,
    deserialize_approval_record,
    deserialize_candidate_config,
    deserialize_code_analysis,
    deserialize_enrichment_result,
    deserialize_explanation_result,
    deserialize_initial_setup,
    deserialize_run_record,
    deserialize_spec,
    deserialize_verification_report,
    serialize_action_bindings,
    serialize_approval_record,
    serialize_candidate_config,
    serialize_code_analysis,
    serialize_enrichment_result,
    serialize_explanation_result,
    serialize_initial_setup,
    serialize_run_record,
    serialize_spec,
    serialize_verification_report,
)
from featureguard.services.verdict_explainer import (
    VERDICT_DEFINITIONS,
    explain_requirement_result,
    explain_verification_report,
)
from featureguard.services.verification_service import VerificationService

__all__ = [
    "ApprovalServiceResult",
    "CandidateModelServiceResult",
    "BindingBridgeService",
    "CandidateService",
    "CandidateValidationResult",
    "CodeIntelService",
    "CodeIntelServiceResult",
    "ContractService",
    "CoverageService",
    "ConfigShowResult",
    "ConfigValidationIssue",
    "ConfigValidationResult",
    "DOMAIN_SERIALIZATION_VERSION",
    "DiagnosticsService",
    "DoctorCheckItem",
    "DoctorReport",
    "DoctorService",
    "KnowledgeService",
    "KnowledgeValidationService",
    "ModelReviewService",
    "ProjectService",
    "ReportService",
    "RequirementAnalysisServiceResult",
    "RequirementReviewService",
    "RunRecord",
    "ServiceApprovalError",
    "ServiceError",
    "ServiceExecutionError",
    "ServiceNotFoundError",
    "ServiceSerializationError",
    "ServiceValidationError",
    "StatelessChecksService",
    "VERDICT_DEFINITIONS",
    "VerificationService",
    "VerificationDiffService",
    "explain_requirement_result",
    "explain_verification_report",
    "deserialize_action_bindings",
    "deserialize_approval_record",
    "deserialize_candidate_config",
    "deserialize_code_analysis",
    "deserialize_enrichment_result",
    "deserialize_explanation_result",
    "deserialize_initial_setup",
    "deserialize_run_record",
    "deserialize_spec",
    "deserialize_verification_report",
    "serialize_action_bindings",
    "serialize_approval_record",
    "serialize_candidate_config",
    "serialize_code_analysis",
    "serialize_enrichment_result",
    "serialize_explanation_result",
    "serialize_initial_setup",
    "serialize_run_record",
    "serialize_spec",
    "serialize_verification_report",
]


def __getattr__(name: str):
    if name == "StatelessChecksService":
        from featureguard.services.checks_service import StatelessChecksService

        return StatelessChecksService
    if name == "BindingBridgeService":
        from featureguard.services.binding_bridge_service import BindingBridgeService

        return BindingBridgeService
    if name == "ContractService":
        from featureguard.services.contract_service import ContractService

        return ContractService
    if name == "CoverageService":
        from featureguard.services.coverage_service import CoverageService

        return CoverageService
    if name == "VerificationDiffService":
        from featureguard.services.verification_diff_service import VerificationDiffService

        return VerificationDiffService
    if name == "DiagnosticsService":
        from featureguard.services.diagnostics_service import DiagnosticsService

        return DiagnosticsService
    if name == "KnowledgeService":
        from featureguard.services.knowledge_service import KnowledgeService

        return KnowledgeService
    if name == "KnowledgeValidationService":
        from featureguard.services.knowledge_validation_service import KnowledgeValidationService

        return KnowledgeValidationService
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
