"""Requirement Intelligence analyzer pipeline."""

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import json
from typing import Any

from featureguard.llm.base import LLMError, LLMProvider, LLMRequest
from featureguard.requirements.config import RequirementAnalysisLimits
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
from featureguard.requirements.prompts import (
    EXTRACTION_JSON_SCHEMA,
    PROMPT_VERSION,
    SCHEMA_VERSION,
    build_extraction_prompts,
    build_repair_prompt,
)
from featureguard.requirements.sectionizer import TextSection, sectionize_text
from featureguard.requirements.validator import (
    GroundingValidationError,
    compute_text_hashes,
    is_authoritative_claim,
    resolve_unique_span_in_section,
    validate_spec,
)


_TOP_LEVEL_KEYS = frozenset({"requirements", "global_invariants"})
_REQ_KEYS = frozenset(
    {
        "title",
        "excerpt",
        "actor",
        "preconditions",
        "action",
        "expected_outcomes",
        "constraints",
        "invariants",
        "status",
        "ambiguities",
    }
)
_CLAIM_KEYS = frozenset({"text", "provenance", "excerpt"})
_AMBIGUITY_KEYS = frozenset({"code", "message", "question_for_user"})
_INVARIANT_KEYS = frozenset(
    {"description", "provenance", "evaluability", "structured_condition", "excerpt"}
)


class RequirementExtractionError(ValueError):
    """Raised when requirement extraction or grounding validation fails."""


class RequirementInputLimitError(RequirementExtractionError):
    """Raised when input requirements or prompt size exceed configured limits."""


@dataclass(frozen=True)
class RequirementAnalysisMetadata:
    """Secret-safe audit metadata recorded for an AI requirement extraction run."""

    prompt_version: str
    schema_version: str
    original_text_sha256: str
    normalized_text_sha256: str
    providers: tuple[str, ...]
    models: tuple[str, ...]
    temperature: float
    max_repair_attempts: int
    repair_attempts_used: int
    section_count: int
    validated: bool
    analyzed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass(frozen=True)
class RequirementAnalysisResult:
    """Combined validated ExpectedBehaviourSpec and audit metadata."""

    spec: ExpectedBehaviourSpec
    metadata: RequirementAnalysisMetadata


def _reject_unexpected_keys(
    obj: dict[str, Any],
    allowed: frozenset[str],
    context: str,
) -> None:
    extra = sorted(set(obj.keys()) - allowed)
    if extra:
        raise RequirementExtractionError(
            f"{context} contains unexpected fields: {extra}."
        )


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


_MAX_EXCERPT_ERROR_CHARS = 200


def _format_rejected_excerpt(excerpt: str) -> str:
    # Lazy import avoids circular dependency:
    # oracle.models -> requirements.models -> requirements.analyzer -> explainer -> oracle.models
    from featureguard.explainer.explainer import sanitize_evidence_text

    sanitized, _ = sanitize_evidence_text(excerpt, _MAX_EXCERPT_ERROR_CHARS)
    return repr(sanitized)


def _resolve_span_with_context(
    normalized_text: str,
    section: TextSection,
    excerpt: str,
    *,
    field_path: str,
    parent_span: SourceSpan | None = None,
) -> SourceSpan:
    if parent_span is not None:
        parent_slice = normalized_text[parent_span.char_start : parent_span.char_end]
        first = parent_slice.find(excerpt)
        if first != -1:
            second = parent_slice.find(excerpt, first + 1)
            if second != -1:
                raise GroundingValidationError(
                    f"Section {section.section_id}, field {field_path}: "
                    "Ambiguous source excerpt: matches multiple locations within the parent requirement. "
                    f"Rejected excerpt: {_format_rejected_excerpt(excerpt)}"
                )
            return resolve_unique_span_in_section(
                normalized_text,
                parent_span.char_start,
                parent_span.char_end,
                excerpt,
            )
    try:
        return resolve_unique_span_in_section(
            normalized_text,
            section.char_start,
            section.char_end,
            excerpt,
        )
    except GroundingValidationError as exc:
        raise GroundingValidationError(
            f"Section {section.section_id}, field {field_path}: {exc} "
            f"Rejected excerpt: {_format_rejected_excerpt(excerpt)}"
        ) from exc


def _resolve_optional_span(
    raw_excerpt: object,
    normalized_text: str,
    section: TextSection,
    *,
    field_path: str,
    parent_span: SourceSpan | None = None,
    fallback_text: str | None = None,
    require_for_explicit: bool = False,
) -> SourceSpan | None:
    if raw_excerpt is None:
        if not require_for_explicit:
            return None
        if fallback_text:
            return _resolve_span_with_context(
                normalized_text,
                section,
                fallback_text,
                field_path=field_path,
                parent_span=parent_span,
            )
        raise RequirementExtractionError(
            f"Section {section.section_id}, field {field_path}: "
            "EXPLICIT claim requires a verbatim source excerpt."
        )
    if not isinstance(raw_excerpt, str) or not raw_excerpt.strip():
        raise RequirementExtractionError(
            f"Section {section.section_id}, field {field_path}: "
            "Claim excerpt, when provided, must be a non-empty string."
        )
    return _resolve_span_with_context(
        normalized_text,
        section,
        raw_excerpt,
        field_path=field_path,
        parent_span=parent_span,
    )


def _parse_claim(
    raw: object,
    normalized_text: str,
    section: TextSection,
    *,
    field_name: str,
    parent_span: SourceSpan | None = None,
) -> ProvenancedClaim:
    if not isinstance(raw, dict):
        raise RequirementExtractionError(f"{field_name} must be a JSON object.")
    _reject_unexpected_keys(raw, _CLAIM_KEYS, field_name)
    text = raw.get("text")
    if not isinstance(text, str) or not text.strip():
        raise RequirementExtractionError(f"{field_name}.text must be a non-empty string.")
    cleaned_text = text.strip()
    provenance = _parse_provenance(raw.get("provenance"))
    span = _resolve_optional_span(
        raw.get("excerpt"),
        normalized_text,
        section,
        field_path=f"{field_name}.excerpt",
        parent_span=parent_span,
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
    max_claims: int,
    parent_span: SourceSpan | None = None,
) -> tuple[ProvenancedClaim, ...]:
    if raw_list is None:
        return ()
    if not isinstance(raw_list, list):
        raise RequirementExtractionError(f"{field_name} must be a JSON array.")
    if len(raw_list) > max_claims:
        raise RequirementExtractionError(
            f"{field_name} exceeds max_claims_per_field ({max_claims})."
        )
    parsed: list[ProvenancedClaim] = []
    seen: set[tuple[str, ProvenanceKind]] = set()
    for idx, item in enumerate(raw_list):
        claim = _parse_claim(
            item,
            normalized_text,
            section,
            field_name=f"{field_name}[{idx}]",
            parent_span=parent_span,
        )
        key = (claim.text, claim.provenance)
        if key in seen:
            raise RequirementExtractionError(
                f"{field_name} contains duplicate claim {claim.text!r}."
            )
        seen.add(key)
        parsed.append(claim)
    return tuple(parsed)


def _parse_ambiguities(
    raw_list: object,
    *,
    max_ambiguities: int,
) -> tuple[AmbiguityFlag, ...]:
    if raw_list is None:
        return ()
    if not isinstance(raw_list, list):
        raise RequirementExtractionError("ambiguities must be a JSON array.")
    if len(raw_list) > max_ambiguities:
        raise RequirementExtractionError(
            f"ambiguities exceeds max_ambiguities_per_requirement ({max_ambiguities})."
        )
    flags: list[AmbiguityFlag] = []
    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            raise RequirementExtractionError(f"ambiguities[{idx}] must be a JSON object.")
        _reject_unexpected_keys(item, _AMBIGUITY_KEYS, f"ambiguities[{idx}]")
        code = item.get("code")
        message = item.get("message")
        question = item.get("question_for_user")
        if not isinstance(code, str) or not code.strip():
            raise RequirementExtractionError(f"Invalid ambiguities[{idx}].code: must be non-empty string.")
        if not isinstance(message, str) or not message.strip():
            raise RequirementExtractionError(f"Invalid ambiguities[{idx}].message: must be non-empty string.")
        if not isinstance(question, str) or not question.strip():
            raise RequirementExtractionError(
                f"Invalid ambiguities[{idx}].question_for_user: must be non-empty string."
            )
        flags.append(
            AmbiguityFlag(
                code=code.strip(),
                message=message.strip(),
                question_for_user=question.strip(),
            )
        )
    return tuple(flags)


def _parse_invariant(
    raw: object,
    invariant_id: str,
    normalized_text: str,
    section: TextSection,
    *,
    field_path: str,
    parent_span: SourceSpan | None = None,
) -> Invariant:
    if not isinstance(raw, dict):
        raise RequirementExtractionError("Invariant entry must be a JSON object.")
    _reject_unexpected_keys(raw, _INVARIANT_KEYS, f"invariant {invariant_id}")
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
        field_path=f"{field_path}.excerpt",
        parent_span=parent_span,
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
    limits: RequirementAnalysisLimits,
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
    _reject_unexpected_keys(payload, _TOP_LEVEL_KEYS, "Extraction response")

    raw_reqs = payload.get("requirements")
    if not isinstance(raw_reqs, list):
        raise RequirementExtractionError("Extraction response missing 'requirements' array.")
    if len(raw_reqs) > limits.max_requirements_per_section:
        raise RequirementExtractionError(
            f"Section {section.section_id} returned {len(raw_reqs)} requirements, "
            f"exceeding max_requirements_per_section ({limits.max_requirements_per_section})."
        )

    requirements: list[AtomicRequirement] = []
    for idx, raw_req in enumerate(raw_reqs):
        if not isinstance(raw_req, dict):
            raise RequirementExtractionError(f"requirements[{idx}] must be a JSON object.")
        _reject_unexpected_keys(raw_req, _REQ_KEYS, f"requirements[{idx}]")
        title = raw_req.get("title")
        if not isinstance(title, str) or not title.strip():
            raise RequirementExtractionError(f"requirements[{idx}].title must be a non-empty string.")

        req_excerpt = raw_req.get("excerpt")
        if not isinstance(req_excerpt, str) or not req_excerpt.strip():
            raise RequirementExtractionError(
                f"requirements[{idx}].excerpt must be a non-empty string."
            )
        req_span = _resolve_span_with_context(
            normalized_text,
            section,
            req_excerpt,
            field_path=f"requirements[{idx}].excerpt",
        )

        raw_actor = raw_req.get("actor")
        actor = (
            None
            if raw_actor is None
            else _parse_claim(
                raw_actor,
                normalized_text,
                section,
                field_name=f"requirements[{idx}].actor",
                parent_span=req_span,
            )
        )
        preconditions = _parse_claim_list(
            raw_req.get("preconditions"),
            normalized_text,
            section,
            field_name=f"requirements[{idx}].preconditions",
            max_claims=limits.max_claims_per_field,
            parent_span=req_span,
        )
        action = _parse_claim(
            raw_req.get("action"),
            normalized_text,
            section,
            field_name=f"requirements[{idx}].action",
            parent_span=req_span,
        )
        outcomes = _parse_claim_list(
            raw_req.get("expected_outcomes"),
            normalized_text,
            section,
            field_name=f"requirements[{idx}].expected_outcomes",
            max_claims=limits.max_claims_per_field,
            parent_span=req_span,
        )
        constraints = _parse_claim_list(
            raw_req.get("constraints"),
            normalized_text,
            section,
            field_name=f"requirements[{idx}].constraints",
            max_claims=limits.max_claims_per_field,
            parent_span=req_span,
        )

        raw_invs = raw_req.get("invariants")
        if raw_invs is None:
            raw_invs = []
        if not isinstance(raw_invs, list):
            raise RequirementExtractionError("invariants must be a JSON array.")
        if len(raw_invs) > limits.max_invariants_per_section:
            raise RequirementExtractionError(
                f"invariants exceeds max_invariants_per_section ({limits.max_invariants_per_section})."
            )
        invariants = tuple(
            _parse_invariant(
                inv,
                f"INV-LOCAL-{idx + 1}-{j + 1}",
                normalized_text,
                section,
                field_path=f"requirements[{idx}].invariants[{j}]",
                parent_span=req_span,
            )
            for j, inv in enumerate(raw_invs)
        )

        ambiguities = list(
            _parse_ambiguities(
                raw_req.get("ambiguities"),
                max_ambiguities=limits.max_ambiguities_per_requirement,
            )
        )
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
        elif status is RequirementStatus.NEEDS_CLARIFICATION and not ambiguities:
            ambiguities.append(
                AmbiguityFlag(
                    code="CLARIFICATION_REQUIRED",
                    message="Requirement is marked needs_clarification without a specific ambiguity question.",
                    question_for_user=(
                        f"Please clarify the expected observable behaviour for: {title.strip()}"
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

    raw_global_invs = payload.get("global_invariants")
    if raw_global_invs is None:
        raw_global_invs = []
    if not isinstance(raw_global_invs, list):
        raise RequirementExtractionError("global_invariants must be a JSON array.")
    if len(raw_global_invs) > limits.max_invariants_per_section:
        raise RequirementExtractionError(
            f"global_invariants exceeds max_invariants_per_section ({limits.max_invariants_per_section})."
        )
    global_invs = [
        _parse_invariant(
            inv,
            f"INV-GLOBAL-{j + 1}",
            normalized_text,
            section,
            field_path=f"global_invariants[{j}]",
        )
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
    limits: RequirementAnalysisLimits,
    system_prompt: str,
    user_prompt: str,
) -> tuple[list[AtomicRequirement], list[Invariant], str, str, int]:
    current_user_prompt = user_prompt

    for attempt in range(max_repair_attempts + 1):
        try:
            response = provider.generate(
                LLMRequest(
                    system_prompt=system_prompt,
                    user_prompt=current_user_prompt,
                    response_format="json",
                    response_schema=EXTRACTION_JSON_SCHEMA,
                    think=False,
                    temperature=temperature,
                )
            )
        except LLMError as exc:
            raise RequirementExtractionError(
                f"LLM provider failed on section {section.section_id}: {type(exc).__name__}."
            ) from exc

        if getattr(response, "truncated", False) or getattr(response, "finish_reason", None) == "length":
            raise RequirementExtractionError(
                f"LLM provider returned a truncated response on section {section.section_id}."
            )

        try:
            reqs, global_invs = _parse_section_payload(
                response.raw_text, normalized_text, section, limits
            )
            return reqs, global_invs, response.provider, response.model, attempt
        except (RequirementExtractionError, GroundingValidationError, ValueError) as exc:
            if attempt >= max_repair_attempts:
                raise RequirementExtractionError(str(exc)) from exc
            current_user_prompt = build_repair_prompt(user_prompt, str(exc))
            if len(system_prompt) + len(current_user_prompt) > limits.max_prompt_chars:
                raise RequirementInputLimitError(
                    f"Repair prompt for section {section.section_id} exceeds max_prompt_chars ({limits.max_prompt_chars})."
                ) from exc

    raise RequirementExtractionError(f"Failed to extract section {section.section_id}.")


def analyze_requirements_with_metadata(
    original_text: str,
    provider: LLMProvider,
    *,
    spec_id: str | None = None,
    temperature: float = 0.0,
    max_repair_attempts: int = 1,
    limits: RequirementAnalysisLimits | None = None,
) -> RequirementAnalysisResult:
    """Analyze natural-language requirements into a grounded spec and audit metadata."""
    if isinstance(max_repair_attempts, bool) or not isinstance(max_repair_attempts, int):
        raise ValueError("max_repair_attempts must be an integer.")
    if not (0 <= max_repair_attempts <= 1):
        raise ValueError("max_repair_attempts must be 0 or 1.")
    active_limits = limits if limits is not None else RequirementAnalysisLimits()
    if not isinstance(active_limits, RequirementAnalysisLimits):
        raise ValueError("limits must be a RequirementAnalysisLimits instance.")

    if not isinstance(original_text, str) or not original_text.strip():
        raise RequirementExtractionError("original_text must be a non-empty string.")
    if len(original_text) > active_limits.max_input_chars:
        raise RequirementInputLimitError(
            f"original_text length ({len(original_text)}) exceeds max_input_chars ({active_limits.max_input_chars})."
        )

    normalized_text, orig_hash, norm_hash = compute_text_hashes(original_text)
    if len(normalized_text) > active_limits.max_input_chars:
        raise RequirementInputLimitError(
            f"Normalized input length ({len(normalized_text)}) exceeds max_input_chars ({active_limits.max_input_chars})."
        )
    sections = sectionize_text(normalized_text)
    if len(sections) > active_limits.max_sections:
        raise RequirementInputLimitError(
            f"Section count ({len(sections)}) exceeds max_sections ({active_limits.max_sections})."
        )
    section_prompts: list[tuple[TextSection, str, str]] = []
    for sec in sections:
        if len(sec.text) > active_limits.max_section_chars:
            raise RequirementInputLimitError(
                f"Section {sec.section_id} length ({len(sec.text)}) exceeds max_section_chars ({active_limits.max_section_chars})."
            )
        sys_p, usr_p = build_extraction_prompts(sec)
        if len(sys_p) + len(usr_p) > active_limits.max_prompt_chars:
            raise RequirementInputLimitError(
                f"Prompt for section {sec.section_id} exceeds max_prompt_chars ({active_limits.max_prompt_chars})."
            )
        section_prompts.append((sec, sys_p, usr_p))

    collected_reqs: list[AtomicRequirement] = []
    collected_global_invs: list[Invariant] = []
    seen_providers: list[str] = []
    seen_models: list[str] = []
    repairs_used = 0

    for section, sys_p, usr_p in section_prompts:
        reqs, global_invs, prov_name, model_name, sec_repairs = _extract_section_with_repair(
            section,
            normalized_text,
            provider,
            temperature=temperature,
            max_repair_attempts=max_repair_attempts,
            limits=active_limits,
            system_prompt=sys_p,
            user_prompt=usr_p,
        )
        collected_reqs.extend(reqs)
        collected_global_invs.extend(global_invs)
        if prov_name not in seen_providers:
            seen_providers.append(prov_name)
        if model_name not in seen_models:
            seen_models.append(model_name)
        repairs_used += sec_repairs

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

    metadata = RequirementAnalysisMetadata(
        prompt_version=PROMPT_VERSION,
        schema_version=SCHEMA_VERSION,
        original_text_sha256=orig_hash,
        normalized_text_sha256=norm_hash,
        providers=tuple(seen_providers),
        models=tuple(seen_models),
        temperature=float(temperature),
        max_repair_attempts=max_repair_attempts,
        repair_attempts_used=repairs_used,
        section_count=len(sections),
        validated=True,
    )
    return RequirementAnalysisResult(spec=spec, metadata=metadata)


def analyze_requirements(
    original_text: str,
    provider: LLMProvider,
    *,
    spec_id: str | None = None,
    temperature: float = 0.0,
    max_repair_attempts: int = 1,
    limits: RequirementAnalysisLimits | None = None,
) -> ExpectedBehaviourSpec:
    """Analyze natural-language requirements into a grounded ExpectedBehaviourSpec."""
    return analyze_requirements_with_metadata(
        original_text,
        provider,
        spec_id=spec_id,
        temperature=temperature,
        max_repair_attempts=max_repair_attempts,
        limits=limits,
    ).spec
