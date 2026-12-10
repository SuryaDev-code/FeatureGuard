"""Requirement Intelligence analyzer pipeline."""

from dataclasses import replace
import json
from typing import Any

from featureguard.llm.base import LLMError, LLMProvider, LLMRequest
from featureguard.requirements.models import (
    AmbiguityFlag,
    AtomicRequirement,
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    Invariant,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.requirements.prompts import build_extraction_prompts, build_repair_prompt
from featureguard.requirements.sectionizer import TextSection, sectionize_text
from featureguard.requirements.validator import (
    GroundingValidationError,
    compute_text_hashes,
    is_authoritative_claim,
    resolve_unique_span_in_section,
    validate_spec,
)


class RequirementExtractionError(ValueError):
    """Raised when requirement extraction or grounding validation fails."""


def _strip_json_fences(raw_text: str) -> str:
    stripped = raw_text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        return "\n".join(lines).strip()
    return stripped


def _parse_provenance(value: object) -> ProvenanceKind:
    if not isinstance(value, str):
        raise RequirementExtractionError("Claim provenance must be a string.")
    try:
        kind = ProvenanceKind(value.strip().lower())
    except ValueError as exc:
        raise RequirementExtractionError(f"Invalid provenance value {value!r}.") from exc
    if kind is ProvenanceKind.CLARIFIED:
        raise RequirementExtractionError(
            "LLM extraction cannot assign 'clarified' provenance."
        )
    return kind


def _parse_evaluability(value: object) -> EvaluabilityKind:
    if not isinstance(value, str):
        raise RequirementExtractionError("Invariant evaluability must be a string.")
    try:
        return EvaluabilityKind(value.strip().lower())
    except ValueError as exc:
        raise RequirementExtractionError(f"Invalid evaluability value {value!r}.") from exc


def _parse_status(value: object) -> RequirementStatus:
    if not isinstance(value, str):
        raise RequirementExtractionError("Requirement status must be a string.")
    try:
        return RequirementStatus(value.strip().lower())
    except ValueError as exc:
        raise RequirementExtractionError(f"Invalid requirement status {value!r}.") from exc


def _resolve_optional_span(
    raw_excerpt: object,
    normalized_text: str,
    section: TextSection,
    *,
    fallback_text: str | None = None,
    require_for_explicit: bool = False,
) -> SourceSpan | None:
    if raw_excerpt is None:
        if not require_for_explicit:
            return None
        if fallback_text:
            return resolve_unique_span_in_section(
                normalized_text,
                section.char_start,
                section.char_end,
                fallback_text,
            )
        raise RequirementExtractionError("EXPLICIT claim requires a verbatim source excerpt.")
    if not isinstance(raw_excerpt, str) or not raw_excerpt.strip():
        raise RequirementExtractionError("Claim excerpt, when provided, must be a non-empty string.")
    return resolve_unique_span_in_section(
        normalized_text,
        section.char_start,
        section.char_end,
        raw_excerpt,
    )


def _parse_claim(
    raw: object,
    normalized_text: str,
    section: TextSection,
    *,
    field_name: str,
) -> ProvenancedClaim:
    if not isinstance(raw, dict):
        raise RequirementExtractionError(f"{field_name} must be a JSON object.")
    text = raw.get("text")
    if not isinstance(text, str) or not text.strip():
        raise RequirementExtractionError(f"{field_name}.text must be a non-empty string.")
    cleaned_text = text.strip()
    provenance = _parse_provenance(raw.get("provenance"))
    span = _resolve_optional_span(
        raw.get("excerpt"),
        normalized_text,
        section,
        fallback_text=cleaned_text,
        require_for_explicit=(provenance is ProvenanceKind.EXPLICIT),
    )
    return ProvenancedClaim(
        text=cleaned_text,
        provenance=provenance,
        source_span=span,
    )


def _parse_claim_list(
    raw_list: object,
    normalized_text: str,
    section: TextSection,
    *,
    field_name: str,
) -> tuple[ProvenancedClaim, ...]:
    if raw_list is None:
        return ()
    if not isinstance(raw_list, list):
        raise RequirementExtractionError(f"{field_name} must be a JSON array.")
    return tuple(
        _parse_claim(item, normalized_text, section, field_name=f"{field_name}[{idx}]")
        for idx, item in enumerate(raw_list)
    )


def _parse_ambiguities(raw_list: object) -> tuple[AmbiguityFlag, ...]:
    if raw_list is None:
        return ()
    if not isinstance(raw_list, list):
        raise RequirementExtractionError("ambiguities must be a JSON array.")
    flags: list[AmbiguityFlag] = []
    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            raise RequirementExtractionError(f"ambiguities[{idx}] must be a JSON object.")
        try:
            flags.append(
                AmbiguityFlag(
                    code=str(item.get("code", "")).strip(),
                    message=str(item.get("message", "")).strip(),
                    question_for_user=str(item.get("question_for_user", "")).strip(),
                )
            )
        except ValueError as exc:
            raise RequirementExtractionError(f"Invalid ambiguities[{idx}]: {exc}") from exc
    return tuple(flags)


def _parse_invariant(
    raw: object,
    invariant_id: str,
    normalized_text: str,
    section: TextSection,
) -> Invariant:
    if not isinstance(raw, dict):
        raise RequirementExtractionError("Invariant entry must be a JSON object.")
    description = raw.get("description")
    if not isinstance(description, str) or not description.strip():
        raise RequirementExtractionError("Invariant description must be a non-empty string.")
    provenance = _parse_provenance(raw.get("provenance"))
    evaluability = _parse_evaluability(raw.get("evaluability"))
    structured_condition = raw.get("structured_condition")
    if structured_condition is not None and not isinstance(structured_condition, str):
        raise RequirementExtractionError("Invariant structured_condition must be a string or null.")
    cleaned_desc = description.strip()
    span = _resolve_optional_span(
        raw.get("excerpt"),
        normalized_text,
        section,
        fallback_text=cleaned_desc,
        require_for_explicit=(provenance is ProvenanceKind.EXPLICIT),
    )
    try:
        return Invariant(
            invariant_id=invariant_id,
            description=cleaned_desc,
            provenance=provenance,
            evaluability=evaluability,
            structured_condition=structured_condition,
            source_span=span,
        )
    except ValueError as exc:
        raise RequirementExtractionError(f"Invalid invariant: {exc}") from exc


def _parse_section_payload(
    raw_text: str,
    normalized_text: str,
    section: TextSection,
) -> tuple[list[AtomicRequirement], list[Invariant]]:
    cleaned_json = _strip_json_fences(raw_text)
    try:
        payload = json.loads(cleaned_json)
    except json.JSONDecodeError as exc:
        raise RequirementExtractionError(
            f"Provider returned invalid JSON for section {section.section_id}."
        ) from exc

    if not isinstance(payload, dict):
        raise RequirementExtractionError("Extraction response JSON must be an object.")

    raw_reqs = payload.get("requirements")
    if not isinstance(raw_reqs, list):
        raise RequirementExtractionError("Extraction response missing 'requirements' array.")

    requirements: list[AtomicRequirement] = []
    for idx, raw_req in enumerate(raw_reqs):
        if not isinstance(raw_req, dict):
            raise RequirementExtractionError(f"requirements[{idx}] must be a JSON object.")
        title = raw_req.get("title")
        if not isinstance(title, str) or not title.strip():
            raise RequirementExtractionError(f"requirements[{idx}].title must be a non-empty string.")

        req_excerpt = raw_req.get("excerpt")
        if not isinstance(req_excerpt, str) or not req_excerpt.strip():
            raise RequirementExtractionError(
                f"requirements[{idx}].excerpt must be a non-empty string."
            )
        req_span = resolve_unique_span_in_section(
            normalized_text,
            section.char_start,
            section.char_end,
            req_excerpt,
        )

        raw_actor = raw_req.get("actor")
        actor = (
            None
            if raw_actor is None
            else _parse_claim(raw_actor, normalized_text, section, field_name="actor")
        )
        preconditions = _parse_claim_list(
            raw_req.get("preconditions"), normalized_text, section, field_name="preconditions"
        )
        action = _parse_claim(
            raw_req.get("action"), normalized_text, section, field_name="action"
        )
        outcomes = _parse_claim_list(
            raw_req.get("expected_outcomes"),
            normalized_text,
            section,
            field_name="expected_outcomes",
        )
        constraints = _parse_claim_list(
            raw_req.get("constraints"), normalized_text, section, field_name="constraints"
        )

        raw_invs = raw_req.get("invariants") or []
        if not isinstance(raw_invs, list):
            raise RequirementExtractionError("invariants must be a JSON array.")
        invariants = tuple(
            _parse_invariant(inv, f"INV-LOCAL-{idx + 1}-{j + 1}", normalized_text, section)
            for j, inv in enumerate(raw_invs)
        )

        ambiguities = list(_parse_ambiguities(raw_req.get("ambiguities")))
        status = _parse_status(raw_req.get("status", "needs_clarification"))

        all_claims: list[ProvenancedClaim] = [action, *preconditions, *outcomes, *constraints]
        if actor is not None:
            all_claims.append(actor)

        if any(c.provenance is ProvenanceKind.CONFLICTING for c in all_claims):
            status = RequirementStatus.CONFLICTING
        elif status is RequirementStatus.CLEAR:
            has_unspecified = any(c.provenance is ProvenanceKind.UNSPECIFIED for c in all_claims)
            has_auth_action = is_authoritative_claim(action)
            has_auth_outcome = any(is_authoritative_claim(o) for o in outcomes)
            if ambiguities or has_unspecified or not has_auth_action or not has_auth_outcome:
                status = RequirementStatus.NEEDS_CLARIFICATION
                if not ambiguities:
                    ambiguities.append(
                        AmbiguityFlag(
                            code="INSUFFICIENT_EXPLICIT_EVIDENCE",
                            message="Requirement lacks authoritative explicit action or expected outcome.",
                            question_for_user=(
                                f"Please clarify the expected observable outcome for: {title.strip()}"
                            ),
                        )
                    )

        requirements.append(
            AtomicRequirement(
                requirement_id="REQ-000",  # Assigned deterministically after sorting
                title=title.strip(),
                actor=actor,
                preconditions=preconditions,
                action=action,
                expected_outcomes=outcomes,
                constraints=constraints,
                invariants=invariants,
                source_span=req_span,
                status=status,
                ambiguities=tuple(ambiguities),
            )
        )

    raw_global_invs = payload.get("global_invariants") or []
    if not isinstance(raw_global_invs, list):
        raise RequirementExtractionError("global_invariants must be a JSON array.")
    global_invs = [
        _parse_invariant(inv, f"INV-GLOBAL-{j + 1}", normalized_text, section)
        for j, inv in enumerate(raw_global_invs)
    ]

    return requirements, global_invs


def _extract_section_with_repair(
    section: TextSection,
    normalized_text: str,
    provider: LLMProvider,
    *,
    temperature: float,
    max_repair_attempts: int,
) -> tuple[list[AtomicRequirement], list[Invariant]]:
    system_prompt, user_prompt = build_extraction_prompts(section)
    current_user_prompt = user_prompt

    for attempt in range(max_repair_attempts + 1):
        try:
            response = provider.generate(
                LLMRequest(
                    system_prompt=system_prompt,
                    user_prompt=current_user_prompt,
                    response_format="json",
                    temperature=temperature,
                )
            )
        except LLMError as exc:
            raise RequirementExtractionError(
                f"LLM provider failed on section {section.section_id}: {type(exc).__name__}."
            ) from exc

        try:
            return _parse_section_payload(response.raw_text, normalized_text, section)
        except (RequirementExtractionError, GroundingValidationError, ValueError) as exc:
            if attempt >= max_repair_attempts:
                raise RequirementExtractionError(str(exc)) from exc
            current_user_prompt = build_repair_prompt(user_prompt, str(exc))

    raise RequirementExtractionError(f"Failed to extract section {section.section_id}.")


def analyze_requirements(
    original_text: str,
    provider: LLMProvider,
    *,
    spec_id: str | None = None,
    temperature: float = 0.0,
    max_repair_attempts: int = 1,
) -> ExpectedBehaviourSpec:
    """Analyze natural-language requirements into a grounded ExpectedBehaviourSpec."""
    if isinstance(max_repair_attempts, bool) or not isinstance(max_repair_attempts, int):
        raise ValueError("max_repair_attempts must be an integer.")
    if not (0 <= max_repair_attempts <= 1):
        raise ValueError("max_repair_attempts must be 0 or 1.")

    normalized_text, orig_hash, norm_hash = compute_text_hashes(original_text)
    sections = sectionize_text(normalized_text)

    collected_reqs: list[AtomicRequirement] = []
    collected_global_invs: list[Invariant] = []

    for section in sections:
        reqs, global_invs = _extract_section_with_repair(
            section,
            normalized_text,
            provider,
            temperature=temperature,
            max_repair_attempts=max_repair_attempts,
        )
        collected_reqs.extend(reqs)
        collected_global_invs.extend(global_invs)

    collected_reqs.sort(key=lambda r: r.source_span.char_start)
    numbered_reqs = tuple(
        replace(req, requirement_id=f"REQ-{idx:03d}")
        for idx, req in enumerate(collected_reqs, start=1)
    )
    numbered_global_invs = tuple(
        replace(inv, invariant_id=f"INV-{idx:03d}")
        for idx, inv in enumerate(collected_global_invs, start=1)
    )

    questions: list[str] = []
    for req in numbered_reqs:
        for flag in req.ambiguities:
            if flag.question_for_user not in questions:
                questions.append(flag.question_for_user)

    spec = ExpectedBehaviourSpec(
        spec_id=spec_id or f"spec-{norm_hash[:12]}",
        original_text_sha256=orig_hash,
        normalized_text_sha256=norm_hash,
        requirements=numbered_reqs,
        global_invariants=numbered_global_invs,
        clarification_questions=tuple(questions),
    )
    validate_spec(spec, original_text)
    return spec
