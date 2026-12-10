"""Domain models for FeatureGuard Requirement Intelligence.

Offset and indexing conventions:
- ``SourceSpan.char_start`` and ``SourceSpan.char_end`` are zero-based,
  half-open Python ``str`` character offsets (``[char_start, char_end)``) into
  the normalized requirement text (not UTF-8 byte offsets).
- ``SourceSpan.line_start`` and ``SourceSpan.line_end`` are one-based
  inclusive line numbers in the normalized requirement text.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import re


_REQUIREMENT_ID_RE = re.compile(r"^REQ-[0-9]{3,}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _require_non_empty_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value


def _require_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer.")
    return value


class ProvenanceKind(StrEnum):
    """Candidate provenance classification for an extracted claim."""

    EXPLICIT = "explicit"
    INFERRED = "inferred"
    UNSPECIFIED = "unspecified"
    CONFLICTING = "conflicting"
    CLARIFIED = "clarified"


class EvaluabilityKind(StrEnum):
    """Indicates whether an invariant is human-readable only or structured."""

    HUMAN_READABLE_ONLY = "human_readable_only"
    STRUCTURED_CANDIDATE = "structured_candidate"
    NOT_EVALUABLE_YET = "not_evaluable_yet"


class RequirementStatus(StrEnum):
    """Clarity status of an atomic requirement."""

    CLEAR = "clear"
    NEEDS_CLARIFICATION = "needs_clarification"
    CONFLICTING = "conflicting"


@dataclass(frozen=True)
class SourceSpan:
    """Exact character and line location in normalized requirement text."""

    char_start: int
    char_end: int
    line_start: int
    line_end: int
    excerpt: str

    def __post_init__(self) -> None:
        c_start = _require_int("char_start", self.char_start)
        c_end = _require_int("char_end", self.char_end)
        l_start = _require_int("line_start", self.line_start)
        l_end = _require_int("line_end", self.line_end)

        if c_start < 0:
            raise ValueError("char_start must be >= 0.")
        if c_end <= c_start:
            raise ValueError("char_end must be greater than char_start.")
        if l_start < 1:
            raise ValueError("line_start must be >= 1.")
        if l_end < l_start:
            raise ValueError("line_end must be >= line_start.")
        if not isinstance(self.excerpt, str) or not self.excerpt:
            raise ValueError("excerpt must be a non-empty string.")
        if len(self.excerpt) != (c_end - c_start):
            raise ValueError(
                f"excerpt length ({len(self.excerpt)}) must equal "
                f"char_end - char_start ({c_end - c_start})."
            )


@dataclass(frozen=True)
class ProvenancedClaim:
    """An individual semantic claim with provenance and optional source/clarification link."""

    text: str
    provenance: ProvenanceKind
    source_span: SourceSpan | None = None
    clarification_id: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str("text", self.text)
        if not isinstance(self.provenance, ProvenanceKind):
            raise ValueError("provenance must be a ProvenanceKind.")
        if self.provenance is ProvenanceKind.CLARIFIED:
            _require_non_empty_str("clarification_id", self.clarification_id)
        elif self.clarification_id is not None:
            raise ValueError(
                "clarification_id may only be set when provenance is ProvenanceKind.CLARIFIED."
            )


@dataclass(frozen=True)
class AmbiguityFlag:
    """Represents missing, ambiguous, or conflicting requirement information."""

    code: str
    message: str
    question_for_user: str

    def __post_init__(self) -> None:
        _require_non_empty_str("code", self.code)
        _require_non_empty_str("message", self.message)
        _require_non_empty_str("question_for_user", self.question_for_user)


@dataclass(frozen=True)
class Invariant:
    """A cross-step or global property derived from requirements."""

    invariant_id: str
    description: str
    provenance: ProvenanceKind
    evaluability: EvaluabilityKind
    structured_condition: str | None = None
    source_span: SourceSpan | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str("invariant_id", self.invariant_id)
        _require_non_empty_str("description", self.description)
        if not isinstance(self.provenance, ProvenanceKind):
            raise ValueError("provenance must be a ProvenanceKind.")
        if not isinstance(self.evaluability, EvaluabilityKind):
            raise ValueError("evaluability must be an EvaluabilityKind.")
        if self.evaluability is EvaluabilityKind.HUMAN_READABLE_ONLY:
            if self.structured_condition is not None:
                raise ValueError(
                    "HUMAN_READABLE_ONLY invariant must not carry a structured_condition."
                )
        elif self.evaluability is EvaluabilityKind.STRUCTURED_CANDIDATE:
            _require_non_empty_str("structured_condition", self.structured_condition)


@dataclass(frozen=True)
class ClarificationRecord:
    """Records a user's answer to an ambiguity question without altering source text."""

    clarification_id: str
    requirement_id: str
    question: str
    answer: str
    answered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        _require_non_empty_str("clarification_id", self.clarification_id)
        _require_non_empty_str("requirement_id", self.requirement_id)
        _require_non_empty_str("question", self.question)
        _require_non_empty_str("answer", self.answer)


@dataclass(frozen=True)
class AtomicRequirement:
    """A single atomic requirement extracted from the user's specification."""

    requirement_id: str
    title: str
    actor: ProvenancedClaim | None
    preconditions: tuple[ProvenancedClaim, ...]
    action: ProvenancedClaim
    expected_outcomes: tuple[ProvenancedClaim, ...]
    constraints: tuple[ProvenancedClaim, ...]
    invariants: tuple[Invariant, ...]
    source_span: SourceSpan
    status: RequirementStatus
    ambiguities: tuple[AmbiguityFlag, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.requirement_id, str) or not _REQUIREMENT_ID_RE.match(
            self.requirement_id
        ):
            raise ValueError(
                f"Invalid requirement_id {self.requirement_id!r}: expected 'REQ-NNN' format."
            )
        _require_non_empty_str("title", self.title)
        if not isinstance(self.status, RequirementStatus):
            raise ValueError("status must be a RequirementStatus.")


@dataclass(frozen=True)
class ExpectedBehaviourSpec:
    """Validated specification of expected behaviour derived from original requirements."""

    spec_id: str
    original_text_sha256: str
    normalized_text_sha256: str
    requirements: tuple[AtomicRequirement, ...]
    global_invariants: tuple[Invariant, ...] = ()
    clarification_questions: tuple[str, ...] = ()
    clarifications_applied: tuple[ClarificationRecord, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("spec_id", self.spec_id)
        if not isinstance(self.original_text_sha256, str) or not _SHA256_HEX_RE.match(
            self.original_text_sha256
        ):
            raise ValueError("original_text_sha256 must be a 64-character lowercase hex SHA-256.")
        if not isinstance(self.normalized_text_sha256, str) or not _SHA256_HEX_RE.match(
            self.normalized_text_sha256
        ):
            raise ValueError("normalized_text_sha256 must be a 64-character lowercase hex SHA-256.")
