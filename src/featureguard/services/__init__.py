"""Framework-agnostic Application Service Layer for FeatureGuard (M8.2)."""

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
    deserialize_code_analysis,
    deserialize_enrichment_result,
    deserialize_explanation_result,
    deserialize_initial_setup,
    deserialize_run_record,
    deserialize_spec,
    deserialize_verification_report,
    serialize_action_bindings,
    serialize_approval_record,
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
    "CodeIntelService",
    "CodeIntelServiceResult",
    "ConfigShowResult",
    "ConfigValidationIssue",
    "ConfigValidationResult",
    "DOMAIN_SERIALIZATION_VERSION",
    "DoctorCheckItem",
    "DoctorReport",
    "DoctorService",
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
    "VERDICT_DEFINITIONS",
    "VerificationService",
    "explain_requirement_result",
    "explain_verification_report",
    "deserialize_action_bindings",
    "deserialize_approval_record",
    "deserialize_code_analysis",
    "deserialize_enrichment_result",
    "deserialize_explanation_result",
    "deserialize_initial_setup",
    "deserialize_run_record",
    "deserialize_spec",
    "deserialize_verification_report",
    "serialize_action_bindings",
    "serialize_approval_record",
    "serialize_code_analysis",
    "serialize_enrichment_result",
    "serialize_explanation_result",
    "serialize_initial_setup",
    "serialize_run_record",
    "serialize_spec",
    "serialize_verification_report",
]
