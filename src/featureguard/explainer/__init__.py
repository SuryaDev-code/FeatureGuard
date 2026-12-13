"""Read-only AI verification result explainer (M7.5B)."""

from featureguard.explainer.config import ExplainerLimits
from featureguard.explainer.explainer import (
    EXPLAINER_PROMPT_VERSION,
    EXPLAINER_SCHEMA_VERSION,
    explain_verification_report,
    prepare_explanation_input,
    sanitize_evidence_text,
    validate_explanation,
)
from featureguard.explainer.models import (
    ExplainerError,
    ExplanationEvidenceItem,
    ExplanationInput,
    ExplanationMetadata,
    ExplanationResult,
    RequirementEvidenceInput,
    RequirementExplanation,
    VerificationExplanation,
)

__all__ = [
    "EXPLAINER_PROMPT_VERSION",
    "EXPLAINER_SCHEMA_VERSION",
    "ExplainerError",
    "ExplainerLimits",
    "ExplanationEvidenceItem",
    "ExplanationInput",
    "ExplanationMetadata",
    "ExplanationResult",
    "RequirementEvidenceInput",
    "RequirementExplanation",
    "VerificationExplanation",
    "explain_verification_report",
    "prepare_explanation_input",
    "sanitize_evidence_text",
    "validate_explanation",
]
