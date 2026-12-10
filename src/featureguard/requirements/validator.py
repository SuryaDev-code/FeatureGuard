"""Deterministic structural and source-grounding validator for requirements.

Normalization rules:
- Line endings ``\\r\\n`` and ``\\r`` are normalized to ``\\n``.
- No other whitespace, Markdown formatting, or character changes are applied.
- ``original_text_sha256`` hashes the exact UTF-8 input before normalization.
- ``normalized_text_sha256`` hashes the normalized UTF-8 text.

Important semantic boundary:
- Substring matching verifies only that an excerpt appears at the referenced
  character/line offsets in the normalized text. It does NOT prove semantic
  entailment of a claim.
"""

from collections.abc import Mapping
import hashlib

from featureguard.requirements.models import (
    AtomicRequirement,
    ClarificationRecord,
    ExpectedBehaviourSpec,
    Invariant,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)


_AUTHORITATIVE_PROVENANCES = frozenset(
    {ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED}
)


class GroundingValidationError(ValueError):
    """Raised when requirement structural or source-grounding validation fails."""


def normalize_requirement_text(original_text: str) -> str:
    """Normalize line endings to ``\\n`` while preserving exact text content."""
    if not isinstance(original_text, str) or not original_text.strip():
        raise GroundingValidationError("Requirement text must be a non-empty string.")
    return original_text.replace("\r\n", "\n").replace("\r", "\n")


def compute_text_hashes(original_text: str) -> tuple[str, str, str]:
    """Return ``(normalized_text, original_sha256, normalized_sha256)``."""
    normalized = normalize_requirement_text(original_text)
    original_hash = hashlib.sha256(original_text.encode("utf-8")).hexdigest()
    normalized_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return normalized, original_hash, normalized_hash


def _line_range_for_offsets(normalized_text: str, char_start: int, char_end: int) -> tuple[int, int]:
    line_start = normalized_text[:char_start].count("\n") + 1
    internal_newlines = normalized_text[char_start : char_end - 1].count("\n")
    line_end = line_start + internal_newlines
    return line_start, line_end


def resolve_unique_source_span(normalized_text: str, excerpt: str) -> SourceSpan:
    """Locate an excerpt uniquely in normalized_text and construct a SourceSpan.

    Raises GroundingValidationError if the excerpt is missing or appears more
    than once (ambiguous location).
    """
    if not isinstance(excerpt, str) or not excerpt:
        raise GroundingValidationError("Source excerpt must be a non-empty string.")

    first = normalized_text.find(excerpt)
    if first == -1:
        raise GroundingValidationError(
            f"Source excerpt {excerpt!r} was not found in normalized requirement text."
        )
    second = normalized_text.find(excerpt, first + 1)
    if second != -1:
        raise GroundingValidationError(
            f"Ambiguous source excerpt {excerpt!r}: matches multiple locations."
        )

    char_start = first
    char_end = first + len(excerpt)
    line_start, line_end = _line_range_for_offsets(normalized_text, char_start, char_end)
    return SourceSpan(
        char_start=char_start,
        char_end=char_end,
        line_start=line_start,
        line_end=line_end,
        excerpt=excerpt,
    )


def resolve_unique_span_in_section(
    normalized_text: str,
    section_char_start: int,
    section_char_end: int,
    excerpt: str,
) -> SourceSpan:
    """Locate an excerpt uniquely within a section and return absolute document SourceSpan."""
    if not isinstance(excerpt, str) or not excerpt:
        raise GroundingValidationError("Source excerpt must be a non-empty string.")
    if section_char_start < 0 or section_char_end > len(normalized_text) or section_char_start >= section_char_end:
        raise GroundingValidationError("Invalid section boundaries for source-span resolution.")

    section_slice = normalized_text[section_char_start:section_char_end]
    first = section_slice.find(excerpt)
    if first == -1:
        raise GroundingValidationError(
            "Source excerpt was not found in the referenced section."
        )
    second = section_slice.find(excerpt, first + 1)
    if second != -1:
        raise GroundingValidationError(
            "Ambiguous source excerpt: matches multiple locations within the section."
        )

    char_start = section_char_start + first
    char_end = char_start + len(excerpt)
    line_start, line_end = _line_range_for_offsets(normalized_text, char_start, char_end)
    span = SourceSpan(
        char_start=char_start,
        char_end=char_end,
        line_start=line_start,
        line_end=line_end,
        excerpt=excerpt,
    )
    validate_source_span(span, normalized_text)
    return span


def validate_source_span(span: SourceSpan, normalized_text: str) -> None:
    """Verify SourceSpan bounds, exact excerpt match, and line-number consistency."""
    if span.char_end > len(normalized_text):
        raise GroundingValidationError(
            f"SourceSpan char_end ({span.char_end}) exceeds text length ({len(normalized_text)})."
        )

    actual_excerpt = normalized_text[span.char_start : span.char_end]
    if actual_excerpt != span.excerpt:
        raise GroundingValidationError(
            f"SourceSpan excerpt mismatch: expected {span.excerpt!r}, found {actual_excerpt!r}."
        )

    expected_line_start, expected_line_end = _line_range_for_offsets(
        normalized_text, span.char_start, span.char_end
    )
    if span.line_start != expected_line_start or span.line_end != expected_line_end:
        raise GroundingValidationError(
            f"SourceSpan line numbers ({span.line_start}-{span.line_end}) do not match "
            f"actual lines ({expected_line_start}-{expected_line_end})."
        )


def is_authoritative_claim(claim: ProvenancedClaim) -> bool:
    """Return True only when a claim is EXPLICIT or user-CLARIFIED."""
    return claim.provenance in _AUTHORITATIVE_PROVENANCES


def _validate_claim(
    claim: ProvenancedClaim,
    requirement_id: str,
    normalized_text: str | None,
    clarification_index: Mapping[str, ClarificationRecord],
) -> None:
    if claim.provenance is ProvenanceKind.EXPLICIT and claim.source_span is None:
        raise GroundingValidationError(
            f"Requirement {requirement_id} has an EXPLICIT claim without a source_span."
        )
    if claim.source_span is not None and normalized_text is not None:
        validate_source_span(claim.source_span, normalized_text)
    if claim.provenance is ProvenanceKind.CLARIFIED:
        record = clarification_index.get(claim.clarification_id or "")
        if record is None:
            raise GroundingValidationError(
                f"Requirement {requirement_id} references unknown clarification_id "
                f"{claim.clarification_id!r}."
            )
        if record.requirement_id != requirement_id:
            raise GroundingValidationError(
                f"Clarification {record.clarification_id!r} belongs to "
                f"{record.requirement_id!r}, not {requirement_id!r}."
            )


def _validate_invariant(invariant: Invariant, normalized_text: str | None) -> None:
    if invariant.provenance is ProvenanceKind.EXPLICIT and invariant.source_span is None:
        raise GroundingValidationError(
            f"Invariant {invariant.invariant_id} is EXPLICIT without a source_span."
        )
    if invariant.source_span is not None and normalized_text is not None:
        validate_source_span(invariant.source_span, normalized_text)


def validate_requirement(
    requirement: AtomicRequirement,
    normalized_text: str | None,
    clarification_index: Mapping[str, ClarificationRecord] | None = None,
) -> None:
    """Validate structural, grounding, clarification, and authority rules for one requirement."""
    clarifications = clarification_index or {}
    if normalized_text is not None:
        validate_source_span(requirement.source_span, normalized_text)

    all_claims: list[ProvenancedClaim] = [requirement.action]
    if requirement.actor is not None:
        all_claims.append(requirement.actor)
    all_claims.extend(requirement.preconditions)
    all_claims.extend(requirement.expected_outcomes)
    all_claims.extend(requirement.constraints)

    for claim in all_claims:
        _validate_claim(claim, requirement.requirement_id, normalized_text, clarifications)

    for invariant in requirement.invariants:
        _validate_invariant(invariant, normalized_text)

    if (
        any(claim.provenance is ProvenanceKind.CONFLICTING for claim in all_claims)
        and requirement.status is not RequirementStatus.CONFLICTING
    ):
        raise GroundingValidationError(
            f"Requirement {requirement.requirement_id} has CONFLICTING claims "
            "and must have status CONFLICTING."
        )

    if requirement.status is RequirementStatus.CLEAR:
        if requirement.ambiguities:
            raise GroundingValidationError(
                f"Requirement {requirement.requirement_id} has open ambiguities "
                "and cannot be marked CLEAR."
            )
        if any(claim.provenance is ProvenanceKind.UNSPECIFIED for claim in all_claims):
            raise GroundingValidationError(
                f"Requirement {requirement.requirement_id} has UNSPECIFIED claims "
                "and cannot be marked CLEAR."
            )
        if not is_authoritative_claim(requirement.action):
            raise GroundingValidationError(
                f"Requirement {requirement.requirement_id} action is {requirement.action.provenance.value} "
                "and cannot be marked CLEAR."
            )
        if not any(is_authoritative_claim(outcome) for outcome in requirement.expected_outcomes):
            raise GroundingValidationError(
                f"Requirement {requirement.requirement_id} has no EXPLICIT or CLARIFIED "
                "expected_outcomes and cannot be marked CLEAR."
            )


def validate_spec_structure(
    spec: ExpectedBehaviourSpec,
    *,
    normalized_text: str | None = None,
) -> None:
    """Validate structural, ID, clarification-reference, and status rules for a spec.

    When ``normalized_text`` is omitted, source-text hash and span-against-text
    checks are not performed.
    """
    seen_req_ids: set[str] = set()
    for req in spec.requirements:
        if req.requirement_id in seen_req_ids:
            raise GroundingValidationError(
                f"Duplicate requirement_id {req.requirement_id!r} in specification."
            )
        seen_req_ids.add(req.requirement_id)

    clarification_index: dict[str, ClarificationRecord] = {}
    for record in spec.clarifications_applied:
        if record.clarification_id in clarification_index:
            raise GroundingValidationError(
                f"Duplicate clarification_id {record.clarification_id!r} in specification."
            )
        if record.requirement_id not in seen_req_ids:
            raise GroundingValidationError(
                f"ClarificationRecord {record.clarification_id!r} references unknown "
                f"requirement_id {record.requirement_id!r}."
            )
        clarification_index[record.clarification_id] = record

    for req in spec.requirements:
        validate_requirement(req, normalized_text, clarification_index)

    seen_inv_ids: set[str] = set()
    for inv in spec.global_invariants:
        if inv.invariant_id in seen_inv_ids:
            raise GroundingValidationError(
                f"Duplicate global invariant_id {inv.invariant_id!r}."
            )
        seen_inv_ids.add(inv.invariant_id)
        _validate_invariant(inv, normalized_text)


def validate_spec(spec: ExpectedBehaviourSpec, original_text: str) -> None:
    """Validate hashes, IDs, clarification references, and grounding for an ExpectedBehaviourSpec."""
    normalized_text, orig_hash, norm_hash = compute_text_hashes(original_text)
    if spec.original_text_sha256 != orig_hash:
        raise GroundingValidationError(
            "ExpectedBehaviourSpec original_text_sha256 does not match original input."
        )
    if spec.normalized_text_sha256 != norm_hash:
        raise GroundingValidationError(
            "ExpectedBehaviourSpec normalized_text_sha256 does not match normalized input."
        )

    validate_spec_structure(spec, normalized_text=normalized_text)
