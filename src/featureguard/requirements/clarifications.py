"""Clarification lifecycle for Requirement Intelligence."""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone

from featureguard.requirements.models import (
    AmbiguityFlag,
    AtomicRequirement,
    ClarificationRecord,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
)
from featureguard.requirements.validator import (
    is_authoritative_claim,
    validate_spec,
    validate_spec_structure,
)


_VALID_TARGET_FIELDS = frozenset(
    {"actor", "preconditions", "action", "expected_outcomes", "constraints"}
)


class ClarificationError(ValueError):
    """Raised when applying clarifications fails validation or scoping rules."""


@dataclass(frozen=True)
class ClarificationInput:
    """User-provided answer targeting a specific requirement ambiguity."""

    clarification_id: str
    requirement_id: str
    question: str
    answer: str
    target_field: str = "expected_outcomes"
    target_claim_index: int | None = None
    resolved: bool = True
    answered_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.clarification_id, str) or not self.clarification_id.strip():
            raise ClarificationError("clarification_id must be a non-empty string.")
        if not isinstance(self.requirement_id, str) or not self.requirement_id.strip():
            raise ClarificationError("requirement_id must be a non-empty string.")
        if not isinstance(self.question, str) or not self.question.strip():
            raise ClarificationError("Clarification question must be a non-empty string.")
        if not isinstance(self.answer, str) or not self.answer.strip():
            raise ClarificationError("Clarification answer must be a non-empty string.")
        if self.target_field not in _VALID_TARGET_FIELDS:
            raise ClarificationError(
                f"Invalid target_field {self.target_field!r}: expected one of "
                f"{', '.join(sorted(_VALID_TARGET_FIELDS))}."
            )
        if self.target_claim_index is not None:
            if isinstance(self.target_claim_index, bool) or not isinstance(
                self.target_claim_index, int
            ) or self.target_claim_index < 0:
                raise ClarificationError("target_claim_index must be a non-negative integer.")


def _apply_to_claim_tuple(
    claims: tuple[ProvenancedClaim, ...],
    new_claim: ProvenancedClaim,
    target_claim_index: int | None,
) -> tuple[ProvenancedClaim, ...]:
    if target_claim_index is not None:
        if target_claim_index >= len(claims):
            raise ClarificationError(
                f"target_claim_index {target_claim_index} out of range for {len(claims)} claims."
            )
        updated = list(claims)
        updated[target_claim_index] = new_claim
        return tuple(updated)

    # If there is a unique UNSPECIFIED placeholder, replace it; if multiple exist, require explicit index.
    unspecified_indexes = [
        idx
        for idx, existing in enumerate(claims)
        if existing.provenance is ProvenanceKind.UNSPECIFIED
    ]
    if len(unspecified_indexes) > 1:
        raise ClarificationError(
            "Ambiguous clarification target: multiple UNSPECIFIED claims exist; "
            "specify target_claim_index."
        )
    updated = list(claims)
    if len(unspecified_indexes) == 1:
        updated[unspecified_indexes[0]] = new_claim
        return tuple(updated)
    updated.append(new_claim)
    return tuple(updated)


def _recompute_status(req: AtomicRequirement) -> RequirementStatus:
    all_claims: list[ProvenancedClaim] = [
        req.action,
        *req.preconditions,
        *req.expected_outcomes,
        *req.constraints,
    ]
    if req.actor is not None:
        all_claims.append(req.actor)

    if req.status is RequirementStatus.CONFLICTING or any(
        c.provenance is ProvenanceKind.CONFLICTING for c in all_claims
    ):
        return RequirementStatus.CONFLICTING

    if req.ambiguities:
        return RequirementStatus.NEEDS_CLARIFICATION

    if any(c.provenance is ProvenanceKind.UNSPECIFIED for c in all_claims):
        return RequirementStatus.NEEDS_CLARIFICATION

    if not is_authoritative_claim(req.action):
        return RequirementStatus.NEEDS_CLARIFICATION

    if not any(is_authoritative_claim(o) for o in req.expected_outcomes):
        return RequirementStatus.NEEDS_CLARIFICATION

    return RequirementStatus.CLEAR


def apply_clarifications(
    spec: ExpectedBehaviourSpec,
    clarifications: Sequence[ClarificationInput],
    *,
    original_text: str | None = None,
) -> ExpectedBehaviourSpec:
    """Apply user clarification answers to an ExpectedBehaviourSpec without mutating it."""
    req_map: dict[str, AtomicRequirement] = {
        req.requirement_id: req for req in spec.requirements
    }
    seen_clr_ids: set[str] = {rec.clarification_id for rec in spec.clarifications_applied}
    new_records: list[ClarificationRecord] = []

    for item in clarifications:
        if not isinstance(item, ClarificationInput):
            raise ClarificationError("Each clarification must be a ClarificationInput instance.")
        if item.clarification_id in seen_clr_ids:
            raise ClarificationError(
                f"Duplicate clarification_id {item.clarification_id!r}."
            )
        if item.requirement_id not in req_map:
            raise ClarificationError(
                f"Unknown requirement_id {item.requirement_id!r}."
            )

        req = req_map[item.requirement_id]
        matching_flags = [
            idx
            for idx, flag in enumerate(req.ambiguities)
            if flag.question_for_user.strip() == item.question.strip()
        ]
        if not matching_flags:
            raise ClarificationError(
                f"Clarification {item.clarification_id!r} does not match any open ambiguity "
                f"question on requirement {item.requirement_id!r}."
            )

        seen_clr_ids.add(item.clarification_id)
        answered_at = item.answered_at or datetime.now(timezone.utc)
        record = ClarificationRecord(
            clarification_id=item.clarification_id.strip(),
            requirement_id=item.requirement_id,
            question=item.question.strip(),
            answer=item.answer.strip(),
            answered_at=answered_at,
        )
        new_records.append(record)

        actor = req.actor
        preconditions = req.preconditions
        action = req.action
        expected_outcomes = req.expected_outcomes
        constraints = req.constraints

        if item.target_field in ("actor", "action"):
            if item.target_claim_index not in (None, 0):
                raise ClarificationError(
                    f"target_claim_index {item.target_claim_index} is invalid for "
                    f"single-claim field {item.target_field!r}; expected None or 0."
                )

        if item.resolved:
            clarified_claim = ProvenancedClaim(
                text=record.answer,
                provenance=ProvenanceKind.CLARIFIED,
                source_span=None,
                clarification_id=record.clarification_id,
            )
            if item.target_field == "actor":
                actor = clarified_claim
            elif item.target_field == "action":
                action = clarified_claim
            elif item.target_field == "preconditions":
                preconditions = _apply_to_claim_tuple(
                    preconditions, clarified_claim, item.target_claim_index
                )
            elif item.target_field == "expected_outcomes":
                expected_outcomes = _apply_to_claim_tuple(
                    expected_outcomes, clarified_claim, item.target_claim_index
                )
            elif item.target_field == "constraints":
                constraints = _apply_to_claim_tuple(
                    constraints, clarified_claim, item.target_claim_index
                )
            drop_idx = matching_flags[0]
            remaining_ambiguities: tuple[AmbiguityFlag, ...] = tuple(
                flag for idx, flag in enumerate(req.ambiguities) if idx != drop_idx
            )
        else:
            remaining_ambiguities = req.ambiguities

        updated_req = replace(
            req,
            actor=actor,
            preconditions=preconditions,
            action=action,
            expected_outcomes=expected_outcomes,
            constraints=constraints,
            ambiguities=remaining_ambiguities,
        )
        updated_req = replace(updated_req, status=_recompute_status(updated_req))
        req_map[req.requirement_id] = updated_req

    updated_reqs = tuple(req_map[req.requirement_id] for req in spec.requirements)
    open_questions: list[str] = []
    for req in updated_reqs:
        for flag in req.ambiguities:
            if flag.question_for_user not in open_questions:
                open_questions.append(flag.question_for_user)

    revised_spec = ExpectedBehaviourSpec(
        spec_id=spec.spec_id,
        original_text_sha256=spec.original_text_sha256,
        normalized_text_sha256=spec.normalized_text_sha256,
        requirements=updated_reqs,
        global_invariants=spec.global_invariants,
        clarification_questions=tuple(open_questions),
        clarifications_applied=(*spec.clarifications_applied, *new_records),
    )

    if original_text is not None:
        validate_spec(revised_spec, original_text)
    else:
        validate_spec_structure(revised_spec)

    return revised_spec
