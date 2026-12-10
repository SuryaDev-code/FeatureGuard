"""Requirement Intelligence domain models and deterministic grounding validator."""

from featureguard.requirements.analyzer import (
    RequirementExtractionError,
    analyze_requirements,
)
from featureguard.requirements.clarifications import (
    ClarificationError,
    ClarificationInput,
    apply_clarifications,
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
    "ExpectedBehaviourSpec",
    "GroundingValidationError",
    "Invariant",
    "ProvenanceKind",
    "ProvenancedClaim",
    "RequirementExtractionError",
    "RequirementStatus",
    "SourceSpan",
    "TextSection",
    "analyze_requirements",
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
