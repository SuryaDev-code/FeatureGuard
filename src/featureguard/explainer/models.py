"""Immutable domain models for the M7.5B read-only verification result explainer."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType

from featureguard.oracle.models import ImplementationStatus, OracleVerdictKind
from featureguard.requirements.models import RequirementStatus


class ExplainerError(ValueError):
    """Raised when explainer inputs or deterministic validation contracts are invalid."""


def _require_non_empty_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExplainerError(f"{name} must be a non-empty string.")
    return value


@dataclass(frozen=True)
class ExplanationEvidenceItem:
    """Bounded, redacted evidence summary derived from one M4 AssertionResult."""

    evidence_id: str
    claim_ref: str
    verdict: OracleVerdictKind
    sequence_id: str | None = None
    step_id: str | None = None
    status_code: int | None = None
    aborted: bool = False
    bounded_reason: str = ""
    bounded_detail: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str("evidence_id", self.evidence_id)
        _require_non_empty_str("claim_ref", self.claim_ref)
        if not isinstance(self.verdict, OracleVerdictKind):
            raise ExplainerError("verdict must be an OracleVerdictKind.")
        if not isinstance(self.aborted, bool):
            raise ExplainerError("aborted must be a boolean.")
        if not isinstance(self.bounded_reason, str):
            raise ExplainerError("bounded_reason must be a string.")
        if not isinstance(self.bounded_detail, str):
            raise ExplainerError("bounded_detail must be a string.")


@dataclass(frozen=True)
class RequirementEvidenceInput:
    """Immutable per-requirement evidence slice for explanation generation."""

    requirement_id: str
    title: str
    spec_status: RequirementStatus
    verdict: OracleVerdictKind
    implementation_status: ImplementationStatus
    authoritative_claim_count: int
    non_authoritative_claim_count: int
    unmapped_authoritative_claims: tuple[str, ...] = ()
    evidence_items: tuple[ExplanationEvidenceItem, ...] = ()
    evidence_truncated: bool = False


@dataclass(frozen=True)
class ExplanationInput:
    """Bounded, immutable input derived exclusively from VerificationReport and safe diagnostics."""

    workflow_id: str
    report_id: str
    spec_id: str
    overall_verdict: OracleVerdictKind
    counts_by_verdict: Mapping[str, int]
    trace_sequence_ids: tuple[str, ...] = ()
    aborted_sequence_ids: tuple[str, ...] = ()
    requirements: tuple[RequirementEvidenceInput, ...] = ()
    requirements_truncated: bool = False
    input_truncated: bool = False
    safe_diagnostics: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("workflow_id", self.workflow_id)
        _require_non_empty_str("report_id", self.report_id)
        _require_non_empty_str("spec_id", self.spec_id)
        if not isinstance(self.overall_verdict, OracleVerdictKind):
            raise ExplainerError("overall_verdict must be an OracleVerdictKind.")
        object.__setattr__(
            self, "counts_by_verdict", MappingProxyType(dict(self.counts_by_verdict))
        )


@dataclass(frozen=True)
class RequirementExplanation:
    """Validated developer-facing explanation for one requirement."""

    requirement_id: str
    reported_status: ImplementationStatus
    explanation: str
    supporting_evidence_refs: tuple[str, ...] = ()
    missing_evidence_notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class VerificationExplanation:
    """Validated read-only developer explanation of an M4 VerificationReport."""

    workflow_id: str
    overall_verdict: OracleVerdictKind
    summary: str
    requirement_explanations: tuple[RequirementExplanation, ...] = ()
    limitations: tuple[str, ...] = ()
    recommended_investigations: tuple[str, ...] = ()
    evidence_coverage_notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ExplanationMetadata:
    """Secret-safe audit metadata for explanation generation (never stores prompts or raw responses)."""

    prompt_version: str
    schema_version: str
    provider: str
    model: str
    repair_attempts_used: int
    input_truncated: bool
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass(frozen=True)
class ExplanationResult:
    """Immutable outcome of optional read-only result explanation."""

    succeeded: bool
    explanation: VerificationExplanation | None = None
    metadata: ExplanationMetadata | None = None
    diagnostic_code: str = "EXPLANATION_NOT_RUN"
    message: str = ""
