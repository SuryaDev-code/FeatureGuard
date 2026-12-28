"""Requirement Intelligence domain models and deterministic grounding validator."""

from featureguard.requirements.analyzer import (
    RequirementAnalysisMetadata,
    RequirementAnalysisResult,
    RequirementExtractionError,
    RequirementInputLimitError,
    analyze_requirements,
    analyze_requirements_with_metadata,
)
from featureguard.requirements.clarifications import (
    ClarificationError,
    ClarificationInput,
    apply_clarifications,
)
from featureguard.requirements.config import RequirementAnalysisLimits
from featureguard.requirements.prompts import (
    EXTRACTION_JSON_SCHEMA,
    PROMPT_VERSION,
    SCHEMA_VERSION,
)
from featureguard.requirements.models import (
    AmbiguityFlag,
    AtomicRequirement,
    ClarificationRecord,
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    Invariant,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.requirements.sectionizer import TextSection, sectionize_text
from featureguard.requirements.validator import (
    GroundingValidationError,
    compute_text_hashes,
    is_authoritative_claim,
    normalize_requirement_text,
    resolve_unique_source_span,
    resolve_unique_span_in_section,
    validate_requirement,
    validate_source_span,
    validate_spec,
    validate_spec_structure,
)

__all__ = [
    "AmbiguityFlag",
    "AtomicRequirement",
    "ClarificationError",
    "ClarificationInput",
    "ClarificationRecord",
    "EvaluabilityKind",
    "EXTRACTION_JSON_SCHEMA",
    "ExpectedBehaviourSpec",
    "GroundingValidationError",
    "Invariant",
    "PROMPT_VERSION",
    "ProvenanceKind",
    "ProvenancedClaim",
    "RequirementAnalysisLimits",
    "RequirementAnalysisMetadata",
    "RequirementAnalysisResult",
    "RequirementExtractionError",
    "RequirementInputLimitError",
    "RequirementStatus",
    "SCHEMA_VERSION",
    "SourceSpan",
    "TextSection",
    "analyze_requirements",
    "analyze_requirements_with_metadata",
    "apply_clarifications",
    "compute_text_hashes",
    "is_authoritative_claim",
    "normalize_requirement_text",
    "resolve_unique_source_span",
    "resolve_unique_span_in_section",
    "sectionize_text",
    "validate_requirement",
    "validate_source_span",
    "validate_spec",
    "validate_spec_structure",
]
