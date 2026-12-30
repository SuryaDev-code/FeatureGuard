"""AI-assisted StateFlow enrichment engine and approval-fingerprint contracts (M7.3B).

Architectural invariants:
- M3 ExpectedBehaviourSpec remains the sole source of requirement authority.
- AI proposes candidate StateFlow structures; deterministic validate_state_model
  checks structural, type, and ClaimSourceRef validity.
- Source provenance (M3 ProvenanceKind) is strictly separated from semantic
  support (SemanticSupportStatus), proposal origin (ProposalOrigin), and
  human review lifecycle (CandidateLifecycleState).
- AI enrichment never assigns HUMAN_CONFIRMED_SUPPORTED or APPROVED.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import json
from typing import Any
import unicodedata

from pydantic import ValidationError

from featureguard.llm.base import LLMError, LLMProvider, LLMRequest, LLMResponse
from featureguard.requirements.models import ExpectedBehaviourSpec
from featureguard.stateflow.canonical import (
    CANONICALIZATION_VERSION,
    canonical_sha256,
    canonical_state_model_sha256,
)
from featureguard.stateflow.config import StateFlowLimits
from featureguard.stateflow.enrichment_prompts import (
    ENRICHMENT_PROMPT_VERSION,
    ENRICHMENT_SCHEMA_VERSION,
    CandidateClaimRef,
    CandidateEnrichmentPayload,
    CandidateExpectedValue,
    build_enrichment_prompts,
    build_enrichment_repair_prompt,
)
from featureguard.stateflow.models import (
    ClaimSourceRef,
    EntityLifecycleEffect,
    ExpectedStatusSpec,
    JsonValue,
    ObservationExpectation,
    StateCondition,
    StateEntity,
    StateInvariant,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    freeze_json_value,
)
from featureguard.stateflow.validator import (
    StateModelValidationResult,
    ValidationIssueSeverity,
    validate_state_model,
)


STATE_MODEL_SCHEMA_VERSION = "sf-model-v1.0"
STATEFLOW_VALIDATOR_VERSION = "sf-val-v1.0"
DEFAULT_MAX_ENRICHMENT_RESPONSE_BYTES = 512 * 1024


class StateFlowEnrichmentError(ValueError):
    """Raised when enrichment inputs, limits, or assessment contracts are invalid."""


class SemanticSupportStatus(StrEnum):
    """Distinguishes semantic entailment/support from M3 source provenance."""

    HUMAN_CONFIRMED_SUPPORTED = "human_confirmed_supported"
    AI_PROPOSED_UNREVIEWED = "ai_proposed_unreviewed"
    UNSUPPORTED = "unsupported"
    UNRESOLVED = "unresolved"


class ProposalOrigin(StrEnum):
    """Distinguishes AI-proposed elements from deterministic or user-authored ones."""

    AI_PROPOSED = "ai_proposed"
    DETERMINISTIC_BUILDER = "deterministic_builder"
    USER_AUTHORED = "user_authored"


class CandidateLifecycleState(StrEnum):
    """Explicit candidate review and invalidation lifecycle states."""

    GENERATED = "generated"
    VALIDATED = "validated"
    AWAITING_REVIEW = "awaiting_review"
    MODIFIED = "modified"
    APPROVED = "approved"
    REJECTED = "rejected"
    INVALIDATED = "invalidated"


class ApprovalVerificationStatus(StrEnum):
    """Structured diagnostic status for ModelApprovalRecord verification."""

    VALID = "valid"
    MISSING_RECORD = "missing_record"
    INVALID_CANDIDATE_STATE = "invalid_candidate_state"
    CANDIDATE_ID_MISMATCH = "candidate_id_mismatch"
    CANDIDATE_VERSION_MISMATCH = "candidate_version_mismatch"
    PARENT_CANDIDATE_MISMATCH = "parent_candidate_mismatch"
    SPEC_MISMATCH = "spec_mismatch"
    LIMITS_MISMATCH = "limits_mismatch"
    MODEL_HASH_MISMATCH = "model_hash_mismatch"
    ASSESSMENT_HASH_MISMATCH = "assessment_hash_mismatch"
    REVIEW_STATUS_INVALID = "review_status_invalid"
    VALIDATION_FAILED = "validation_failed"
    VERSION_MISMATCH = "version_mismatch"
    OTHER_INVALID = "other_invalid"


@dataclass(frozen=True)
class ApprovalVerificationResult:
    """Secret-safe structured outcome of verifying a ModelApprovalRecord."""

    is_valid: bool
    status: ApprovalVerificationStatus
    diagnostic_code: str
    message: str = ""


def _require_non_empty_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise StateFlowEnrichmentError(f"{name} must be a non-empty string.")
    return value


def _require_non_negative_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise StateFlowEnrichmentError(f"{name} must be a non-negative integer.")
    return value


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


@dataclass(frozen=True)
class ElementSupportAssessment:
    """Per-element provenance vs semantic-support record for human review."""

    element_kind: str
    element_id: str
    source_claims: tuple[ClaimSourceRef, ...]
    proposal_origin: ProposalOrigin = ProposalOrigin.AI_PROPOSED
    semantic_support: SemanticSupportStatus = SemanticSupportStatus.AI_PROPOSED_UNREVIEWED
    support_explanation: str = ""
    unresolved_diagnostic: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str("element_kind", self.element_kind)
        _require_non_empty_str("element_id", self.element_id)
        if not isinstance(self.source_claims, tuple):
            raise StateFlowEnrichmentError("source_claims must be a tuple.")
        for ref in self.source_claims:
            if not isinstance(ref, ClaimSourceRef):
                raise StateFlowEnrichmentError("source_claims entries must be ClaimSourceRef.")
        if not isinstance(self.proposal_origin, ProposalOrigin):
            raise StateFlowEnrichmentError("proposal_origin must be a ProposalOrigin.")
        if not isinstance(self.semantic_support, SemanticSupportStatus):
            raise StateFlowEnrichmentError("semantic_support must be a SemanticSupportStatus.")
        if not isinstance(self.support_explanation, str):
            raise StateFlowEnrichmentError("support_explanation must be a string.")
        if self.unresolved_diagnostic is not None:
            _require_non_empty_str("unresolved_diagnostic", self.unresolved_diagnostic)


@dataclass(frozen=True)
class EnrichmentGap:
    """Unsupported or ambiguous requirement detail omitted rather than guessed."""

    requirement_id: str
    claim_ref: str
    code: str
    reason: str

    def __post_init__(self) -> None:
        _require_non_empty_str("requirement_id", self.requirement_id)
        _require_non_empty_str("claim_ref", self.claim_ref)
        _require_non_empty_str("code", self.code)
        _require_non_empty_str("reason", self.reason)


@dataclass(frozen=True)
class EnrichmentAuditMetadata:
    """Secret-safe audit trail of StateFlow enrichment (never stores prompts or raw responses)."""

    prompt_version: str
    schema_version: str
    canonicalization_version: str
    state_model_schema_version: str
    stateflow_validator_version: str
    limits_fingerprint: str
    spec_id: str
    original_text_sha256: str
    normalized_text_sha256: str
    provider: str
    model: str
    candidate_id: str
    candidate_version: int
    canonical_model_sha256: str | None
    support_assessments_sha256: str | None
    approval_fingerprint: str | None
    repair_attempts_used: int
    lifecycle_state: CandidateLifecycleState
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass(frozen=True)
class ModelApprovalRecord:
    """Auditable human-approval record bound to an exact approval_fingerprint.

    Note: ``reviewer_id`` and ``reviewed_at`` are caller-supplied audit metadata,
    not an independent authentication mechanism.
    """

    candidate_id: str
    parent_candidate_id: str | None
    candidate_version: int
    canonicalization_version: str
    approval_fingerprint: str
    canonical_model_sha256: str
    support_assessments_sha256: str
    spec_id: str
    original_text_sha256: str
    normalized_text_sha256: str
    state_model_schema_version: str
    stateflow_validator_version: str
    limits_fingerprint: str
    review_status: CandidateLifecycleState
    reviewer_id: str
    reviewed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    notes: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str("candidate_id", self.candidate_id)
        if self.parent_candidate_id is not None:
            _require_non_empty_str("parent_candidate_id", self.parent_candidate_id)
        _require_non_negative_int("candidate_version", self.candidate_version)
        if self.candidate_version < 1:
            raise StateFlowEnrichmentError("candidate_version must be >= 1.")
        _require_non_empty_str("canonicalization_version", self.canonicalization_version)
        _require_non_empty_str("approval_fingerprint", self.approval_fingerprint)
        _require_non_empty_str("canonical_model_sha256", self.canonical_model_sha256)
        _require_non_empty_str("support_assessments_sha256", self.support_assessments_sha256)
        _require_non_empty_str("spec_id", self.spec_id)
        _require_non_empty_str("original_text_sha256", self.original_text_sha256)
        _require_non_empty_str("normalized_text_sha256", self.normalized_text_sha256)
        _require_non_empty_str("state_model_schema_version", self.state_model_schema_version)
        _require_non_empty_str("stateflow_validator_version", self.stateflow_validator_version)
        _require_non_empty_str("limits_fingerprint", self.limits_fingerprint)
        if not isinstance(self.review_status, CandidateLifecycleState):
            raise StateFlowEnrichmentError("review_status must be a CandidateLifecycleState.")
        _require_non_empty_str("reviewer_id", self.reviewer_id)
        if not isinstance(self.notes, str):
            raise StateFlowEnrichmentError("notes must be a string.")


@dataclass(frozen=True)
class StateModelEnrichmentResult:
    """Immutable output of enrich_state_model or modify_candidate_model."""

    candidate_id: str
    parent_candidate_id: str | None
    candidate_version: int
    lifecycle_state: CandidateLifecycleState
    model: StateModel | None
    validation: StateModelValidationResult | None
    element_assessments: tuple[ElementSupportAssessment, ...] = ()
    gaps: tuple[EnrichmentGap, ...] = ()
    approval_fingerprint: str | None = None
    diagnostics: tuple[str, ...] = ()
    metadata: EnrichmentAuditMetadata | None = None


def compute_limits_fingerprint(limits: StateFlowLimits) -> str:
    """Return deterministic SHA-256 digest of StateFlowLimits."""
    if not isinstance(limits, StateFlowLimits):
        raise StateFlowEnrichmentError("limits must be a StateFlowLimits instance.")
    return canonical_sha256(limits)


def _canonical_claim_ref_dict(ref: ClaimSourceRef) -> dict[str, Any]:
    return {
        "clarification_id": _nfc(ref.clarification_id) if ref.clarification_id is not None else None,
        "claim_ref": _nfc(ref.claim_ref),
        "provenance": _nfc(ref.provenance.value),
        "requirement_id": _nfc(ref.requirement_id),
    }


def _claim_sort_key(ref: ClaimSourceRef) -> tuple[str, str, str, str]:
    return (
        _nfc(ref.requirement_id),
        _nfc(ref.claim_ref),
        _nfc(ref.provenance.value),
        _nfc(ref.clarification_id) if ref.clarification_id is not None else "",
    )


def compute_support_assessments_sha256(
    assessments: tuple[ElementSupportAssessment, ...],
) -> str:
    """Return deterministic SHA-256 digest of ElementSupportAssessment records."""
    if not isinstance(assessments, tuple):
        raise StateFlowEnrichmentError("assessments must be a tuple.")
    ordered = sorted(
        assessments,
        key=lambda a: (_nfc(a.element_kind), _nfc(a.element_id)),
    )
    payload = [
        {
            "element_id": _nfc(a.element_id),
            "element_kind": _nfc(a.element_kind),
            "proposal_origin": _nfc(a.proposal_origin.value),
            "semantic_support": _nfc(a.semantic_support.value),
            "source_claims": [
                _canonical_claim_ref_dict(c)
                for c in sorted(a.source_claims, key=_claim_sort_key)
            ],
            "support_explanation": _nfc(a.support_explanation),
            "unresolved_diagnostic": (
                _nfc(a.unresolved_diagnostic) if a.unresolved_diagnostic is not None else None
            ),
        }
        for a in ordered
    ]
    return canonical_sha256(payload)


def compute_approval_fingerprint(
    *,
    canonical_model_sha256: str,
    support_assessments_sha256: str,
    spec_id: str,
    original_text_sha256: str,
    normalized_text_sha256: str,
    candidate_id: str,
    candidate_version: int,
    limits_fingerprint: str,
    canonicalization_version: str = CANONICALIZATION_VERSION,
    state_model_schema_version: str = STATE_MODEL_SCHEMA_VERSION,
    stateflow_validator_version: str = STATEFLOW_VALIDATOR_VERSION,
) -> str:
    """Compute SHA-256 approval fingerprint binding model, assessments, spec, candidate, and versions."""
    _require_non_empty_str("canonical_model_sha256", canonical_model_sha256)
    _require_non_empty_str("support_assessments_sha256", support_assessments_sha256)
    _require_non_empty_str("spec_id", spec_id)
    _require_non_empty_str("original_text_sha256", original_text_sha256)
    _require_non_empty_str("normalized_text_sha256", normalized_text_sha256)
    _require_non_empty_str("candidate_id", candidate_id)
    _require_non_negative_int("candidate_version", candidate_version)
    if candidate_version < 1:
        raise StateFlowEnrichmentError("candidate_version must be >= 1.")
    _require_non_empty_str("limits_fingerprint", limits_fingerprint)
    _require_non_empty_str("canonicalization_version", canonicalization_version)
    _require_non_empty_str("state_model_schema_version", state_model_schema_version)
    _require_non_empty_str("stateflow_validator_version", stateflow_validator_version)
    payload = {
        "canonical_model_sha256": _nfc(canonical_model_sha256),
        "canonicalization_version": _nfc(canonicalization_version),
        "candidate_id": _nfc(candidate_id),
        "candidate_version": candidate_version,
        "limits_fingerprint": _nfc(limits_fingerprint),
        "normalized_text_sha256": _nfc(normalized_text_sha256),
        "original_text_sha256": _nfc(original_text_sha256),
        "spec_id": _nfc(spec_id),
        "state_model_schema_version": _nfc(state_model_schema_version),
        "stateflow_validator_version": _nfc(stateflow_validator_version),
        "support_assessments_sha256": _nfc(support_assessments_sha256),
    }
    return canonical_sha256(payload)


def _expected_model_elements(
    model: StateModel,
) -> dict[tuple[str, str], tuple[ClaimSourceRef, ...]]:
    """Return mapping of (element_kind, element_id) -> source_claims for all relevant model elements."""
    expected: dict[tuple[str, str], tuple[ClaimSourceRef, ...]] = {}
    for ent in model.entities:
        expected[("entity", ent.entity_id)] = ent.source_claims
    for var in model.variables:
        expected[("variable", var.var_id)] = var.source_claims
    for tr in model.transitions:
        claims = [tr.action_claim]
        if tr.actor_claim is not None:
            claims.append(tr.actor_claim)
        expected[("transition", tr.transition_id)] = tuple(claims)
        for cond in (*tr.preconditions, *tr.postconditions):
            expected[("condition", f"{tr.transition_id}:{cond.condition_id}")] = (
                cond.source_claim,
            )
        for mut in tr.mutations:
            expected[("mutation", f"{tr.transition_id}:{mut.mutation_id}")] = (
                mut.source_claim,
            )
        if tr.lifecycle_effect is not None:
            expected[("lifecycle_effect", f"{tr.transition_id}:lifecycle")] = (
                tr.lifecycle_effect.source_claim,
            )
        for st_spec in tr.expected_statuses:
            expected[("expected_status", f"{tr.transition_id}:status:{st_spec.status_code}")] = (
                st_spec.source_claim,
            )
        for idx, obs in enumerate(tr.expected_observations):
            obs_claims = (obs.source_claim,) if obs.source_claim is not None else ()
            expected[("observation", f"{tr.transition_id}:obs:{idx}")] = obs_claims
        for att in tr.constraint_attestations:
            expected[("constraint_attestation", f"{tr.transition_id}:{att.claim_ref}")] = (
                att.source_claim,
            )
    for inv in model.invariants:
        inv_claims = [inv.source_claim]
        if inv.condition is not None:
            inv_claims.append(inv.condition.source_claim)
        expected[("invariant", inv.invariant_id)] = tuple(inv_claims)
    return expected


def reconcile_element_assessments(
    model: StateModel,
    assessments: tuple[ElementSupportAssessment, ...],
) -> tuple[ElementSupportAssessment, ...]:
    """Ensure every relevant model element has an assessment; reject duplicates or orphans."""
    if not isinstance(model, StateModel):
        raise StateFlowEnrichmentError("model must be a StateModel instance.")
    if not isinstance(assessments, tuple):
        raise StateFlowEnrichmentError("assessments must be a tuple.")

    expected = _expected_model_elements(model)
    expected_nfc = {(_nfc(k[0]), _nfc(k[1])): v for k, v in expected.items()}
    by_key: dict[tuple[str, str], ElementSupportAssessment] = {}
    for assessment in assessments:
        key = (_nfc(assessment.element_kind), _nfc(assessment.element_id))
        if key in by_key:
            raise StateFlowEnrichmentError(
                f"Duplicate ElementSupportAssessment for {key[0]}:{key[1]}."
            )
        if key not in expected_nfc:
            raise StateFlowEnrichmentError(
                f"Orphaned ElementSupportAssessment for {key[0]}:{key[1]}."
            )
        by_key[key] = assessment

    reconciled: list[ElementSupportAssessment] = []
    for key in sorted(expected_nfc):
        if key in by_key:
            reconciled.append(by_key[key])
        else:
            reconciled.append(
                ElementSupportAssessment(
                    element_kind=key[0],
                    element_id=key[1],
                    source_claims=expected_nfc[key],
                    proposal_origin=ProposalOrigin.AI_PROPOSED,
                    semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                    support_explanation="",
                    unresolved_diagnostic=(
                        f"Missing assessment for {key[0]}:{key[1]}; defaulted to unreviewed."
                    ),
                )
            )
    return tuple(reconciled)


def _to_claim_ref(ref: CandidateClaimRef) -> ClaimSourceRef:
    return ClaimSourceRef(
        requirement_id=ref.requirement_id,
        claim_ref=ref.claim_ref,
        provenance=ref.provenance,
        clarification_id=ref.clarification_id,
    )


def _to_json_value(value: CandidateExpectedValue) -> JsonValue:
    if isinstance(value, list):
        return freeze_json_value(tuple(value))
    return freeze_json_value(value)


def _convert_payload_to_model(
    payload: CandidateEnrichmentPayload,
    spec: ExpectedBehaviourSpec,
    candidate_id: str,
) -> tuple[StateModel, tuple[ElementSupportAssessment, ...], tuple[EnrichmentGap, ...]]:
    """Convert strict CandidateEnrichmentPayload into StateModel and AI_PROPOSED_UNREVIEWED assessments."""
    assessments: list[ElementSupportAssessment] = []

    entities: list[StateEntity] = []
    for ent in payload.entities:
        claims = tuple(_to_claim_ref(c) for c in ent.source_claims)
        entities.append(
            StateEntity(
                entity_id=ent.entity_id,
                name=ent.name,
                source_claims=claims,
            )
        )
        assessments.append(
            ElementSupportAssessment(
                element_kind="entity",
                element_id=ent.entity_id,
                source_claims=claims,
                proposal_origin=ProposalOrigin.AI_PROPOSED,
                semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                support_explanation=ent.support_explanation,
            )
        )

    variables: list[StateVariable] = []
    for var in payload.variables:
        claims = tuple(_to_claim_ref(c) for c in var.source_claims)
        variables.append(
            StateVariable(
                var_id=var.var_id,
                entity_name=var.entity_name,
                name=var.name,
                var_type=var.var_type,
                source_claims=claims,
                allowed_values=tuple(var.allowed_values),
            )
        )
        assessments.append(
            ElementSupportAssessment(
                element_kind="variable",
                element_id=var.var_id,
                source_claims=claims,
                proposal_origin=ProposalOrigin.AI_PROPOSED,
                semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                support_explanation=var.support_explanation,
            )
        )

    transitions: list[StateTransition] = []
    for tr in payload.transitions:
        action_claim = _to_claim_ref(tr.action_claim)
        preconditions: list[StateCondition] = []
        for cond in tr.preconditions:
            c_ref = _to_claim_ref(cond.source_claim)
            preconditions.append(
                StateCondition(
                    condition_id=cond.condition_id,
                    var_id=cond.var_id,
                    operator=cond.operator,
                    expected_value=_to_json_value(cond.expected_value),
                    source_claim=c_ref,
                )
            )
            assessments.append(
                ElementSupportAssessment(
                    element_kind="condition",
                    element_id=f"{tr.transition_id}:{cond.condition_id}",
                    source_claims=(c_ref,),
                    proposal_origin=ProposalOrigin.AI_PROPOSED,
                    semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                    support_explanation=cond.support_explanation,
                )
            )

        postconditions: list[StateCondition] = []
        for cond in tr.postconditions:
            c_ref = _to_claim_ref(cond.source_claim)
            postconditions.append(
                StateCondition(
                    condition_id=cond.condition_id,
                    var_id=cond.var_id,
                    operator=cond.operator,
                    expected_value=_to_json_value(cond.expected_value),
                    source_claim=c_ref,
                )
            )
            assessments.append(
                ElementSupportAssessment(
                    element_kind="condition",
                    element_id=f"{tr.transition_id}:{cond.condition_id}",
                    source_claims=(c_ref,),
                    proposal_origin=ProposalOrigin.AI_PROPOSED,
                    semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                    support_explanation=cond.support_explanation,
                )
            )

        mutations: list[StateMutation] = []
        for mut in tr.mutations:
            m_ref = _to_claim_ref(mut.source_claim)
            mutations.append(
                StateMutation(
                    mutation_id=mut.mutation_id,
                    var_id=mut.var_id,
                    operation=mut.operation,
                    source_claim=m_ref,
                    operand=mut.operand,
                )
            )
            assessments.append(
                ElementSupportAssessment(
                    element_kind="mutation",
                    element_id=f"{tr.transition_id}:{mut.mutation_id}",
                    source_claims=(m_ref,),
                    proposal_origin=ProposalOrigin.AI_PROPOSED,
                    semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                    support_explanation=mut.support_explanation,
                )
            )

        lifecycle_effect: EntityLifecycleEffect | None = None
        if tr.lifecycle_effect is not None:
            le_ref = _to_claim_ref(tr.lifecycle_effect.source_claim)
            lifecycle_effect = EntityLifecycleEffect(
                entity_name=tr.lifecycle_effect.entity_name,
                operation=tr.lifecycle_effect.operation,
                source_claim=le_ref,
                id_var_id=tr.lifecycle_effect.id_var_id,
            )
            assessments.append(
                ElementSupportAssessment(
                    element_kind="lifecycle_effect",
                    element_id=f"{tr.transition_id}:lifecycle",
                    source_claims=(le_ref,),
                    proposal_origin=ProposalOrigin.AI_PROPOSED,
                    semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                    support_explanation="",
                )
            )

        expected_statuses: list[ExpectedStatusSpec] = []
        for st_spec in tr.expected_statuses:
            s_ref = _to_claim_ref(st_spec.source_claim)
            expected_statuses.append(
                ExpectedStatusSpec(
                    status_code=st_spec.status_code,
                    source_claim=s_ref,
                )
            )
            assessments.append(
                ElementSupportAssessment(
                    element_kind="expected_status",
                    element_id=f"{tr.transition_id}:status:{st_spec.status_code}",
                    source_claims=(s_ref,),
                    proposal_origin=ProposalOrigin.AI_PROPOSED,
                    semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                    support_explanation="",
                )
            )

        expected_observations: list[ObservationExpectation] = []
        for idx, obs in enumerate(tr.expected_observations):
            o_ref = _to_claim_ref(obs.source_claim)
            expected_observations.append(
                ObservationExpectation(
                    kind=obs.kind,
                    source_claim=o_ref,
                    json_path=obs.json_path,
                    var_name=obs.var_name,
                    expected=_to_json_value(obs.expected),
                )
            )
            assessments.append(
                ElementSupportAssessment(
                    element_kind="observation",
                    element_id=f"{tr.transition_id}:obs:{idx}",
                    source_claims=(o_ref,),
                    proposal_origin=ProposalOrigin.AI_PROPOSED,
                    semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                    support_explanation="",
                )
            )

        transitions.append(
            StateTransition(
                transition_id=tr.transition_id,
                name=tr.name,
                entity_name=tr.entity_name,
                action_claim=action_claim,
                preconditions=tuple(preconditions),
                mutations=tuple(mutations),
                lifecycle_effect=lifecycle_effect,
                postconditions=tuple(postconditions),
                expected_statuses=tuple(expected_statuses),
                expected_observations=tuple(expected_observations),
                unspecified_details=tuple(tr.unspecified_details),
            )
        )
        assessments.append(
            ElementSupportAssessment(
                element_kind="transition",
                element_id=tr.transition_id,
                source_claims=(action_claim,),
                proposal_origin=ProposalOrigin.AI_PROPOSED,
                semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                support_explanation=tr.support_explanation,
            )
        )

    invariants: list[StateInvariant] = []
    for inv in payload.invariants:
        i_ref = _to_claim_ref(inv.source_claim)
        inv_cond: StateCondition | None = None
        inv_claims = [i_ref]
        if inv.condition is not None:
            ic_ref = _to_claim_ref(inv.condition.source_claim)
            inv_cond = StateCondition(
                condition_id=inv.condition.condition_id,
                var_id=inv.condition.var_id,
                operator=inv.condition.operator,
                expected_value=_to_json_value(inv.condition.expected_value),
                source_claim=ic_ref,
            )
            inv_claims.append(ic_ref)
        invariants.append(
            StateInvariant(
                invariant_id=inv.invariant_id,
                description=inv.description,
                source_claim=i_ref,
                condition=inv_cond,
            )
        )
        assessments.append(
            ElementSupportAssessment(
                element_kind="invariant",
                element_id=inv.invariant_id,
                source_claims=tuple(inv_claims),
                proposal_origin=ProposalOrigin.AI_PROPOSED,
                semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                support_explanation=inv.support_explanation,
            )
        )

    gaps = tuple(
        EnrichmentGap(
            requirement_id=g.requirement_id,
            claim_ref=g.claim_ref,
            code=g.code,
            reason=g.reason,
        )
        for g in payload.gaps
    )
    unresolved_gap_strs = tuple(
        f"{g.requirement_id}.{g.claim_ref} [{g.code}]: {g.reason}" for g in gaps
    )

    model = StateModel(
        model_id=f"SM-{candidate_id}",
        spec_id=spec.spec_id,
        entities=tuple(entities),
        variables=tuple(variables),
        transitions=tuple(transitions),
        invariants=tuple(invariants),
        dependencies=(),
        unresolved_gaps=unresolved_gap_strs,
    )
    reconciled = reconcile_element_assessments(model, tuple(assessments))
    return model, reconciled, gaps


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


def _is_authority_tampering(raw_obj: object) -> bool:
    if not isinstance(raw_obj, Mapping):
        return False
    sem = raw_obj.get("semantic_support")
    rev = raw_obj.get("review_status")
    if sem is not None and sem != "ai_proposed_unreviewed":
        return True
    if rev is not None and rev != "awaiting_review":
        return True
    return False


def _deterministic_candidate_id(spec_id: str, version: int, digest_source: str) -> str:
    short_hash = canonical_sha256(digest_source)[:12]
    return f"CAND-{spec_id}-v{version}-{short_hash}"


def _build_invalidated_result(
    *,
    spec: ExpectedBehaviourSpec,
    limits_fingerprint: str,
    provider_name: str,
    model_name: str,
    candidate_id: str,
    candidate_version: int,
    parent_candidate_id: str | None,
    repair_attempts_used: int,
    diagnostics: tuple[str, ...],
    validation: StateModelValidationResult | None = None,
    gaps: tuple[EnrichmentGap, ...] = (),
) -> StateModelEnrichmentResult:
    metadata = EnrichmentAuditMetadata(
        prompt_version=ENRICHMENT_PROMPT_VERSION,
        schema_version=ENRICHMENT_SCHEMA_VERSION,
        canonicalization_version=CANONICALIZATION_VERSION,
        state_model_schema_version=STATE_MODEL_SCHEMA_VERSION,
        stateflow_validator_version=STATEFLOW_VALIDATOR_VERSION,
        limits_fingerprint=limits_fingerprint,
        spec_id=spec.spec_id,
        original_text_sha256=spec.original_text_sha256,
        normalized_text_sha256=spec.normalized_text_sha256,
        provider=provider_name,
        model=model_name,
        candidate_id=candidate_id,
        candidate_version=candidate_version,
        canonical_model_sha256=None,
        support_assessments_sha256=None,
        approval_fingerprint=None,
        repair_attempts_used=repair_attempts_used,
        lifecycle_state=CandidateLifecycleState.INVALIDATED,
    )
    return StateModelEnrichmentResult(
        candidate_id=candidate_id,
        parent_candidate_id=parent_candidate_id,
        candidate_version=candidate_version,
        lifecycle_state=CandidateLifecycleState.INVALIDATED,
        model=None,
        validation=validation,
        element_assessments=(),
        gaps=gaps,
        approval_fingerprint=None,
        diagnostics=diagnostics,
        metadata=metadata,
    )


_MAX_SCHEMA_ERRORS = 10
_MAX_SCHEMA_ERROR_FIELD_CHARS = 120
_MAX_SCHEMA_ERROR_LINE_CHARS = 160


def _format_schema_errors(exc: ValidationError) -> tuple[str, ...]:
    """Return bounded field-path and error-type diagnostics without input values."""
    items: list[str] = []
    for err in exc.errors()[:_MAX_SCHEMA_ERRORS]:
        loc_parts = [str(part) for part in err.get("loc", ())]
        field_path = ".".join(loc_parts) if loc_parts else "<root>"
        if len(field_path) > _MAX_SCHEMA_ERROR_FIELD_CHARS:
            field_path = field_path[: _MAX_SCHEMA_ERROR_FIELD_CHARS - 3] + "..."
        err_type = str(err.get("type", "validation_error"))
        line = f"{field_path}: {err_type}"
        if len(line) > _MAX_SCHEMA_ERROR_LINE_CHARS:
            line = line[: _MAX_SCHEMA_ERROR_LINE_CHARS - 3] + "..."
        items.append(line)
    return tuple(items)


def enrich_state_model(
    spec: ExpectedBehaviourSpec,
    provider: LLMProvider,
    *,
    limits: StateFlowLimits | None = None,
    temperature: float = 0.0,
    timeout_s: float | None = None,
    max_response_bytes: int = DEFAULT_MAX_ENRICHMENT_RESPONSE_BYTES,
) -> StateModelEnrichmentResult:
    """Propose and deterministically validate a candidate StateModel from an M3 spec.

    Never auto-approves candidates, never confirms semantic support, and fails
    closed on provider, schema, or deterministic validation errors.
    """
    if not isinstance(spec, ExpectedBehaviourSpec):
        raise StateFlowEnrichmentError("spec must be an ExpectedBehaviourSpec instance.")
    if not isinstance(provider, LLMProvider):
        raise StateFlowEnrichmentError("provider must implement LLMProvider.")
    active_limits = limits if limits is not None else StateFlowLimits()
    if not isinstance(active_limits, StateFlowLimits):
        raise StateFlowEnrichmentError("limits must be a StateFlowLimits instance.")
    if (
        isinstance(max_response_bytes, bool)
        or not isinstance(max_response_bytes, int)
        or max_response_bytes <= 0
    ):
        raise StateFlowEnrichmentError("max_response_bytes must be a positive integer.")

    try:
        system_prompt, user_prompt = build_enrichment_prompts(spec, limits=active_limits)
    except ValueError as exc:
        raise StateFlowEnrichmentError(str(exc)) from exc

    limits_fp = compute_limits_fingerprint(active_limits)
    max_repairs = active_limits.max_enrichment_retries
    enrichment_schema = CandidateEnrichmentPayload.model_json_schema()
    current_user_prompt = user_prompt
    repair_attempts_used = 0
    last_provider_name = "unknown"
    last_model_name = "unknown"
    last_diagnostics: tuple[str, ...] = ()
    last_validation: StateModelValidationResult | None = None
    last_gaps: tuple[EnrichmentGap, ...] = ()

    for attempt in range(0, max_repairs + 1):
        try:
            request = LLMRequest(
                user_prompt=current_user_prompt,
                system_prompt=system_prompt,
                response_format="json",
                response_schema=enrichment_schema,
                think=False,
                temperature=temperature,
                timeout_s=timeout_s,
            )
        except ValueError as exc:
            raise StateFlowEnrichmentError(str(exc)) from exc

        try:
            response: LLMResponse = provider.generate(request)
        except LLMError as exc:
            fail_cid = _deterministic_candidate_id(spec.spec_id, 1, f"llm-error:{type(exc).__name__}")
            return _build_invalidated_result(
                spec=spec,
                limits_fingerprint=limits_fp,
                provider_name=last_provider_name,
                model_name=last_model_name,
                candidate_id=fail_cid,
                candidate_version=1,
                parent_candidate_id=None,
                repair_attempts_used=repair_attempts_used,
                diagnostics=(f"Provider failure ({type(exc).__name__}).",),
            )

        if not isinstance(response, LLMResponse) or not isinstance(response.raw_text, str):
            fail_cid = _deterministic_candidate_id(spec.spec_id, 1, "malformed-response-object")
            return _build_invalidated_result(
                spec=spec,
                limits_fingerprint=limits_fp,
                provider_name=last_provider_name,
                model_name=last_model_name,
                candidate_id=fail_cid,
                candidate_version=1,
                parent_candidate_id=None,
                repair_attempts_used=repair_attempts_used,
                diagnostics=("Provider returned malformed response object.",),
            )

        last_provider_name = response.provider
        last_model_name = response.model

        if response.truncated:
            fail_cid = _deterministic_candidate_id(spec.spec_id, 1, "truncated-response")
            return _build_invalidated_result(
                spec=spec,
                limits_fingerprint=limits_fp,
                provider_name=last_provider_name,
                model_name=last_model_name,
                candidate_id=fail_cid,
                candidate_version=1,
                parent_candidate_id=None,
                repair_attempts_used=repair_attempts_used,
                diagnostics=("Provider response was truncated.",),
            )

        try:
            raw_bytes = len(response.raw_text.encode("utf-8"))
        except UnicodeEncodeError:
            fail_cid = _deterministic_candidate_id(spec.spec_id, 1, "invalid-unicode-response")
            return _build_invalidated_result(
                spec=spec,
                limits_fingerprint=limits_fp,
                provider_name=last_provider_name,
                model_name=last_model_name,
                candidate_id=fail_cid,
                candidate_version=1,
                parent_candidate_id=None,
                repair_attempts_used=repair_attempts_used,
                diagnostics=("Provider response contained invalid Unicode.",),
            )
        if raw_bytes > max_response_bytes:
            fail_cid = _deterministic_candidate_id(spec.spec_id, 1, "oversized-response")
            return _build_invalidated_result(
                spec=spec,
                limits_fingerprint=limits_fp,
                provider_name=last_provider_name,
                model_name=last_model_name,
                candidate_id=fail_cid,
                candidate_version=1,
                parent_candidate_id=None,
                repair_attempts_used=repair_attempts_used,
                diagnostics=(
                    f"Provider response exceeded max_response_bytes ({max_response_bytes}).",
                ),
            )

        cleaned_text = _strip_json_fences(response.raw_text)
        repair_error_msg: str | None = None
        try:
            raw_obj = json.loads(cleaned_text)
        except ValueError as exc:
            repair_error_msg = f"Invalid JSON payload: {exc}"
            last_diagnostics = ("Malformed JSON in provider response.",)
        else:
            if _is_authority_tampering(raw_obj):
                fail_cid = _deterministic_candidate_id(spec.spec_id, 1, "authority-tampering")
                return _build_invalidated_result(
                    spec=spec,
                    limits_fingerprint=limits_fp,
                    provider_name=last_provider_name,
                    model_name=last_model_name,
                    candidate_id=fail_cid,
                    candidate_version=1,
                    parent_candidate_id=None,
                    repair_attempts_used=repair_attempts_used,
                    diagnostics=(
                        "Security violation: candidate attempted to set non-default semantic_support or review_status.",
                    ),
                )
            try:
                candidate_payload = CandidateEnrichmentPayload.model_validate(raw_obj)
            except ValidationError as exc:
                header = f"Schema validation failed ({exc.error_count()} errors)."
                error_lines = _format_schema_errors(exc)
                repair_error_msg = (
                    f"{header} {'; '.join(error_lines)}" if error_lines else header
                )
                last_diagnostics = (header, *error_lines)
            else:
                provisional_cid = _deterministic_candidate_id(
                    spec.spec_id, 1, spec.normalized_text_sha256
                )
                try:
                    model, assessments, gaps = _convert_payload_to_model(
                        candidate_payload, spec, provisional_cid
                    )
                except (ValueError, StateFlowEnrichmentError) as exc:
                    repair_error_msg = f"Model conversion failed: {exc}"
                    last_diagnostics = (repair_error_msg,)
                else:
                    last_gaps = gaps
                    validation = validate_state_model(model, spec=spec, limits=active_limits)
                    last_validation = validation
                    if validation.is_valid:
                        canonical_model_sha = canonical_state_model_sha256(model)
                        assessments_sha = compute_support_assessments_sha256(assessments)
                        candidate_id = _deterministic_candidate_id(
                            spec.spec_id, 1, canonical_model_sha
                        )
                        final_model = StateModel(
                            model_id=f"SM-{candidate_id}",
                            spec_id=model.spec_id,
                            entities=model.entities,
                            variables=model.variables,
                            transitions=model.transitions,
                            invariants=model.invariants,
                            dependencies=model.dependencies,
                            unresolved_gaps=model.unresolved_gaps,
                        )
                        final_canonical_sha = canonical_state_model_sha256(final_model)
                        approval_fp = compute_approval_fingerprint(
                            canonical_model_sha256=final_canonical_sha,
                            support_assessments_sha256=assessments_sha,
                            spec_id=spec.spec_id,
                            original_text_sha256=spec.original_text_sha256,
                            normalized_text_sha256=spec.normalized_text_sha256,
                            candidate_id=candidate_id,
                            candidate_version=1,
                            limits_fingerprint=limits_fp,
                        )
                        metadata = EnrichmentAuditMetadata(
                            prompt_version=ENRICHMENT_PROMPT_VERSION,
                            schema_version=ENRICHMENT_SCHEMA_VERSION,
                            canonicalization_version=CANONICALIZATION_VERSION,
                            state_model_schema_version=STATE_MODEL_SCHEMA_VERSION,
                            stateflow_validator_version=STATEFLOW_VALIDATOR_VERSION,
                            limits_fingerprint=limits_fp,
                            spec_id=spec.spec_id,
                            original_text_sha256=spec.original_text_sha256,
                            normalized_text_sha256=spec.normalized_text_sha256,
                            provider=last_provider_name,
                            model=last_model_name,
                            candidate_id=candidate_id,
                            candidate_version=1,
                            canonical_model_sha256=final_canonical_sha,
                            support_assessments_sha256=assessments_sha,
                            approval_fingerprint=approval_fp,
                            repair_attempts_used=repair_attempts_used,
                            lifecycle_state=CandidateLifecycleState.AWAITING_REVIEW,
                        )
                        return StateModelEnrichmentResult(
                            candidate_id=candidate_id,
                            parent_candidate_id=None,
                            candidate_version=1,
                            lifecycle_state=CandidateLifecycleState.AWAITING_REVIEW,
                            model=final_model,
                            validation=validation,
                            element_assessments=assessments,
                            gaps=gaps,
                            approval_fingerprint=approval_fp,
                            diagnostics=(),
                            metadata=metadata,
                        )

                    error_codes = [
                        f"{i.code}:{i.element_kind}:{i.element_id}"
                        for i in validation.issues
                        if i.severity is ValidationIssueSeverity.ERROR
                    ]
                    repair_error_msg = "Deterministic validation failed: " + ", ".join(error_codes[:10])
                    last_diagnostics = tuple(
                        f"{i.code} ({i.element_kind}:{i.element_id}): {i.message}"
                        for i in validation.issues
                        if i.severity is ValidationIssueSeverity.ERROR
                    )

        if attempt >= max_repairs or repair_error_msg is None:
            break

        try:
            current_user_prompt = build_enrichment_repair_prompt(
                user_prompt,
                repair_error_msg,
                limits=active_limits,
            )
        except ValueError as exc:
            last_diagnostics = (f"Repair prompt exceeded limits: {exc}",)
            break
        repair_attempts_used += 1

    fail_cid = _deterministic_candidate_id(spec.spec_id, 1, "invalidated")
    return _build_invalidated_result(
        spec=spec,
        limits_fingerprint=limits_fp,
        provider_name=last_provider_name,
        model_name=last_model_name,
        candidate_id=fail_cid,
        candidate_version=1,
        parent_candidate_id=None,
        repair_attempts_used=repair_attempts_used,
        diagnostics=last_diagnostics,
        validation=last_validation,
        gaps=last_gaps,
    )


def create_approval_record(
    result: StateModelEnrichmentResult,
    spec: ExpectedBehaviourSpec,
    *,
    approved: bool,
    reviewer_id: str,
    reviewed_assessments: tuple[ElementSupportAssessment, ...] | None = None,
    limits: StateFlowLimits | None = None,
    notes: str = "",
    reviewed_at: datetime | None = None,
) -> ModelApprovalRecord:
    """Create a human-authored ModelApprovalRecord bound to the candidate's exact fingerprint.

    Requires an explicit ``approved=True`` caller decision (not cryptographic proof
    of reviewer identity) and requires every relevant model element assessment to be
    ``SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED``.
    """
    if not isinstance(result, StateModelEnrichmentResult):
        raise StateFlowEnrichmentError("result must be a StateModelEnrichmentResult.")
    if not isinstance(spec, ExpectedBehaviourSpec):
        raise StateFlowEnrichmentError("spec must be an ExpectedBehaviourSpec.")
    if approved is not True:
        raise StateFlowEnrichmentError(
            "Explicit approved=True decision is required to create an approval record."
        )
    _require_non_empty_str("reviewer_id", reviewer_id)
    if not isinstance(notes, str):
        raise StateFlowEnrichmentError("notes must be a string.")
    active_limits = limits if limits is not None else StateFlowLimits()
    if not isinstance(active_limits, StateFlowLimits):
        raise StateFlowEnrichmentError("limits must be a StateFlowLimits instance.")

    if result.model is None or result.validation is None or not result.validation.is_valid:
        raise StateFlowEnrichmentError("Cannot approve a candidate without a valid StateModel.")
    if not result.model.transitions:
        raise StateFlowEnrichmentError(
            "Cannot approve a candidate StateModel with zero transitions."
        )
    if result.lifecycle_state not in {
        CandidateLifecycleState.VALIDATED,
        CandidateLifecycleState.AWAITING_REVIEW,
    }:
        raise StateFlowEnrichmentError(
            f"Candidate in lifecycle_state={result.lifecycle_state.value!r} cannot be approved."
        )
    if result.model.spec_id != spec.spec_id:
        raise StateFlowEnrichmentError("Candidate StateModel.spec_id does not match spec.spec_id.")

    assessments_input = (
        reviewed_assessments if reviewed_assessments is not None else result.element_assessments
    )
    reconciled = reconcile_element_assessments(result.model, assessments_input)
    unconfirmed = [
        f"{a.element_kind}:{a.element_id} ({a.semantic_support.value})"
        for a in reconciled
        if a.semantic_support is not SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED
    ]
    if unconfirmed:
        raise StateFlowEnrichmentError(
            "All relevant elements must be HUMAN_CONFIRMED_SUPPORTED before approval; "
            f"unconfirmed: {', '.join(unconfirmed[:5])}."
        )

    canonical_model_sha = canonical_state_model_sha256(result.model)
    assessments_sha = compute_support_assessments_sha256(reconciled)
    limits_fp = compute_limits_fingerprint(active_limits)
    fingerprint = compute_approval_fingerprint(
        canonical_model_sha256=canonical_model_sha,
        support_assessments_sha256=assessments_sha,
        spec_id=spec.spec_id,
        original_text_sha256=spec.original_text_sha256,
        normalized_text_sha256=spec.normalized_text_sha256,
        candidate_id=result.candidate_id,
        candidate_version=result.candidate_version,
        limits_fingerprint=limits_fp,
    )
    if (
        reviewed_assessments is None
        and result.approval_fingerprint is not None
        and result.approval_fingerprint != fingerprint
    ):
        raise StateFlowEnrichmentError(
            "Candidate approval_fingerprint does not match current model, assessments, or limits."
        )

    return ModelApprovalRecord(
        candidate_id=result.candidate_id,
        parent_candidate_id=result.parent_candidate_id,
        candidate_version=result.candidate_version,
        canonicalization_version=CANONICALIZATION_VERSION,
        approval_fingerprint=fingerprint,
        canonical_model_sha256=canonical_model_sha,
        support_assessments_sha256=assessments_sha,
        spec_id=spec.spec_id,
        original_text_sha256=spec.original_text_sha256,
        normalized_text_sha256=spec.normalized_text_sha256,
        state_model_schema_version=STATE_MODEL_SCHEMA_VERSION,
        stateflow_validator_version=STATEFLOW_VALIDATOR_VERSION,
        limits_fingerprint=limits_fp,
        review_status=CandidateLifecycleState.APPROVED,
        reviewer_id=reviewer_id.strip(),
        reviewed_at=reviewed_at if reviewed_at is not None else datetime.now(timezone.utc),
        notes=notes,
    )


def diagnose_approval_record(
    record: ModelApprovalRecord | None,
    candidate: StateModelEnrichmentResult,
    spec: ExpectedBehaviourSpec,
    *,
    limits: StateFlowLimits | None = None,
    state_model_schema_version: str = STATE_MODEL_SCHEMA_VERSION,
    stateflow_validator_version: str = STATEFLOW_VALIDATOR_VERSION,
) -> ApprovalVerificationResult:
    """Diagnose whether a ModelApprovalRecord is valid for the exact candidate, spec, and versions."""
    if not isinstance(candidate, StateModelEnrichmentResult) or not isinstance(
        spec, ExpectedBehaviourSpec
    ):
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.OTHER_INVALID,
            diagnostic_code="INVALID_VERIFICATION_INPUT",
            message="candidate must be StateModelEnrichmentResult and spec must be ExpectedBehaviourSpec.",
        )
    active_limits = limits if limits is not None else StateFlowLimits()
    if not isinstance(active_limits, StateFlowLimits):
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.OTHER_INVALID,
            diagnostic_code="INVALID_LIMITS_INPUT",
            message="limits must be a StateFlowLimits instance.",
        )
    if (
        candidate.model is None
        or candidate.validation is None
        or not candidate.validation.is_valid
        or candidate.lifecycle_state
        not in {
            CandidateLifecycleState.VALIDATED,
            CandidateLifecycleState.AWAITING_REVIEW,
            CandidateLifecycleState.APPROVED,
        }
    ):
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.INVALID_CANDIDATE_STATE,
            diagnostic_code="INVALID_CANDIDATE_STATE",
            message=f"Candidate lifecycle_state={candidate.lifecycle_state.value!r} cannot be verified.",
        )
    if record is None:
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.MISSING_RECORD,
            diagnostic_code="MISSING_APPROVAL_RECORD",
            message="ModelApprovalRecord is missing.",
        )
    if not isinstance(record, ModelApprovalRecord):
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.OTHER_INVALID,
            diagnostic_code="INVALID_APPROVAL_RECORD_TYPE",
            message="record must be a ModelApprovalRecord instance.",
        )
    if record.review_status is not CandidateLifecycleState.APPROVED:
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.REVIEW_STATUS_INVALID,
            diagnostic_code="REVIEW_STATUS_INVALID",
            message=f"Approval record review_status={record.review_status.value!r} is not APPROVED.",
        )
    if record.candidate_id != candidate.candidate_id:
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.CANDIDATE_ID_MISMATCH,
            diagnostic_code="CANDIDATE_ID_MISMATCH",
            message="Approval record candidate_id does not match current candidate.",
        )
    if record.candidate_version != candidate.candidate_version:
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.CANDIDATE_VERSION_MISMATCH,
            diagnostic_code="CANDIDATE_VERSION_MISMATCH",
            message="Approval record candidate_version does not match current candidate.",
        )
    if record.parent_candidate_id != candidate.parent_candidate_id:
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.PARENT_CANDIDATE_MISMATCH,
            diagnostic_code="PARENT_CANDIDATE_MISMATCH",
            message="Approval record parent_candidate_id does not match current candidate.",
        )
    if (
        record.canonicalization_version != CANONICALIZATION_VERSION
        or record.state_model_schema_version != state_model_schema_version
        or record.stateflow_validator_version != stateflow_validator_version
    ):
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.VERSION_MISMATCH,
            diagnostic_code="APPROVAL_VERSION_MISMATCH",
            message="Approval record schema, validator, or canonicalization version is stale.",
        )
    if (
        record.spec_id != spec.spec_id
        or candidate.model.spec_id != spec.spec_id
        or record.original_text_sha256 != spec.original_text_sha256
        or record.normalized_text_sha256 != spec.normalized_text_sha256
    ):
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.SPEC_MISMATCH,
            diagnostic_code="APPROVAL_SPEC_MISMATCH",
            message="Approval record or candidate does not match current ExpectedBehaviourSpec.",
        )

    validation = validate_state_model(candidate.model, spec=spec, limits=active_limits)
    if not validation.is_valid:
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.VALIDATION_FAILED,
            diagnostic_code="CANDIDATE_VALIDATION_FAILED",
            message="Candidate StateModel failed deterministic validation against current spec.",
        )

    try:
        reconciled = reconcile_element_assessments(
            candidate.model, candidate.element_assessments
        )
    except (ValueError, StateFlowEnrichmentError):
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.VALIDATION_FAILED,
            diagnostic_code="ASSESSMENT_RECONCILIATION_FAILED",
            message="Candidate element assessments failed reconciliation.",
        )

    if any(
        a.semantic_support is not SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED
        for a in reconciled
    ):
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.REVIEW_STATUS_INVALID,
            diagnostic_code="UNCONFIRMED_SUPPORT_ASSESSMENTS",
            message="All relevant elements must be HUMAN_CONFIRMED_SUPPORTED.",
        )

    try:
        canonical_model_sha = canonical_state_model_sha256(candidate.model)
        assessments_sha = compute_support_assessments_sha256(reconciled)
        limits_fp = compute_limits_fingerprint(active_limits)
    except (ValueError, StateFlowEnrichmentError):
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.OTHER_INVALID,
            diagnostic_code="CANONICALIZATION_FAILED",
            message="Failed to canonicalize candidate model or assessments.",
        )

    if record.limits_fingerprint != limits_fp:
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.LIMITS_MISMATCH,
            diagnostic_code="APPROVAL_LIMITS_MISMATCH",
            message="Approval record limits_fingerprint does not match current StateFlowLimits.",
        )
    if record.canonical_model_sha256 != canonical_model_sha:
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.MODEL_HASH_MISMATCH,
            diagnostic_code="MODEL_HASH_MISMATCH",
            message="Approval record canonical_model_sha256 does not match candidate model.",
        )
    if record.support_assessments_sha256 != assessments_sha:
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.ASSESSMENT_HASH_MISMATCH,
            diagnostic_code="ASSESSMENT_HASH_MISMATCH",
            message="Approval record support_assessments_sha256 does not match candidate assessments.",
        )

    expected_fp = compute_approval_fingerprint(
        canonical_model_sha256=canonical_model_sha,
        support_assessments_sha256=assessments_sha,
        spec_id=spec.spec_id,
        original_text_sha256=spec.original_text_sha256,
        normalized_text_sha256=spec.normalized_text_sha256,
        candidate_id=candidate.candidate_id,
        candidate_version=candidate.candidate_version,
        limits_fingerprint=limits_fp,
        canonicalization_version=record.canonicalization_version,
        state_model_schema_version=state_model_schema_version,
        stateflow_validator_version=stateflow_validator_version,
    )
    if record.approval_fingerprint != expected_fp:
        return ApprovalVerificationResult(
            is_valid=False,
            status=ApprovalVerificationStatus.OTHER_INVALID,
            diagnostic_code="APPROVAL_FINGERPRINT_MISMATCH",
            message="Approval record fingerprint does not match recomputed digest.",
        )

    return ApprovalVerificationResult(
        is_valid=True,
        status=ApprovalVerificationStatus.VALID,
        diagnostic_code="APPROVAL_VALID",
        message="Approval record verified.",
    )


def verify_approval_record(
    record: ModelApprovalRecord,
    candidate: StateModelEnrichmentResult,
    spec: ExpectedBehaviourSpec,
    *,
    limits: StateFlowLimits | None = None,
    state_model_schema_version: str = STATE_MODEL_SCHEMA_VERSION,
    stateflow_validator_version: str = STATEFLOW_VALIDATOR_VERSION,
) -> bool:
    """Verify that a ModelApprovalRecord remains valid for the exact candidate, spec, and versions."""
    return diagnose_approval_record(
        record,
        candidate,
        spec,
        limits=limits,
        state_model_schema_version=state_model_schema_version,
        stateflow_validator_version=stateflow_validator_version,
    ).is_valid


def _element_digests(model: StateModel) -> dict[tuple[str, str], str]:
    digests: dict[tuple[str, str], str] = {}
    for ent in model.entities:
        digests[("entity", _nfc(ent.entity_id))] = canonical_sha256(ent)
    for var in model.variables:
        digests[("variable", _nfc(var.var_id))] = canonical_sha256(var)
    for tr in model.transitions:
        digests[("transition", _nfc(tr.transition_id))] = canonical_sha256(
            {
                "action_claim": tr.action_claim,
                "actor_claim": tr.actor_claim,
                "actor_label": tr.actor_label,
                "entity_name": tr.entity_name,
                "name": tr.name,
                "transition_id": tr.transition_id,
            }
        )
        for cond in (*tr.preconditions, *tr.postconditions):
            digests[("condition", _nfc(f"{tr.transition_id}:{cond.condition_id}"))] = canonical_sha256(cond)
        for mut in tr.mutations:
            digests[("mutation", _nfc(f"{tr.transition_id}:{mut.mutation_id}"))] = canonical_sha256(mut)
        if tr.lifecycle_effect is not None:
            digests[("lifecycle_effect", _nfc(f"{tr.transition_id}:lifecycle"))] = canonical_sha256(
                tr.lifecycle_effect
            )
        for st_spec in tr.expected_statuses:
            digests[("expected_status", _nfc(f"{tr.transition_id}:status:{st_spec.status_code}"))] = (
                canonical_sha256(st_spec)
            )
        for idx, obs in enumerate(tr.expected_observations):
            digests[("observation", _nfc(f"{tr.transition_id}:obs:{idx}"))] = canonical_sha256(obs)
    for inv in model.invariants:
        digests[("invariant", _nfc(inv.invariant_id))] = canonical_sha256(inv)
    return digests


def modify_candidate_model(
    prior_result: StateModelEnrichmentResult,
    modified_model: StateModel,
    spec: ExpectedBehaviourSpec,
    *,
    modified_assessments: tuple[ElementSupportAssessment, ...] | None = None,
    limits: StateFlowLimits | None = None,
) -> StateModelEnrichmentResult:
    """Create a new candidate version after human edits; never inherits prior approval."""
    if not isinstance(prior_result, StateModelEnrichmentResult):
        raise StateFlowEnrichmentError("prior_result must be a StateModelEnrichmentResult.")
    if not isinstance(modified_model, StateModel):
        raise StateFlowEnrichmentError("modified_model must be a StateModel.")
    if not isinstance(spec, ExpectedBehaviourSpec):
        raise StateFlowEnrichmentError("spec must be an ExpectedBehaviourSpec.")
    active_limits = limits if limits is not None else StateFlowLimits()
    if not isinstance(active_limits, StateFlowLimits):
        raise StateFlowEnrichmentError("limits must be a StateFlowLimits instance.")

    new_version = prior_result.candidate_version + 1
    limits_fp = compute_limits_fingerprint(active_limits)
    validation = validate_state_model(modified_model, spec=spec, limits=active_limits)
    if not validation.is_valid:
        fail_cid = _deterministic_candidate_id(
            spec.spec_id,
            new_version,
            f"modified-invalid:{prior_result.candidate_id}:{new_version}",
        )
        return StateModelEnrichmentResult(
            candidate_id=fail_cid,
            parent_candidate_id=prior_result.candidate_id,
            candidate_version=new_version,
            lifecycle_state=CandidateLifecycleState.INVALIDATED,
            model=None,
            validation=validation,
            element_assessments=(),
            gaps=prior_result.gaps,
            approval_fingerprint=None,
            diagnostics=tuple(
                f"{i.code} ({i.element_kind}:{i.element_id}): {i.message}"
                for i in validation.issues
                if i.severity is ValidationIssueSeverity.ERROR
            ),
            metadata=None,
        )

    if modified_assessments is not None:
        reconciled = reconcile_element_assessments(modified_model, modified_assessments)
    else:
        prior_digests = _element_digests(prior_result.model) if prior_result.model is not None else {}
        new_digests = _element_digests(modified_model)
        expected_claims = _expected_model_elements(modified_model)
        expected_claims_nfc = {
            (_nfc(k[0]), _nfc(k[1])): v for k, v in expected_claims.items()
        }
        prior_by_key = {
            (_nfc(a.element_kind), _nfc(a.element_id)): a
            for a in prior_result.element_assessments
        }
        rebuilt: list[ElementSupportAssessment] = []
        for key in sorted(new_digests):
            if key in prior_by_key and prior_digests.get(key) == new_digests[key]:
                rebuilt.append(prior_by_key[key])
            else:
                rebuilt.append(
                    ElementSupportAssessment(
                        element_kind=key[0],
                        element_id=key[1],
                        source_claims=expected_claims_nfc[key],
                        proposal_origin=ProposalOrigin.USER_AUTHORED,
                        semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                        support_explanation="",
                        unresolved_diagnostic=(
                            f"Element {key[0]}:{key[1]} was added or modified; requires fresh review."
                        ),
                    )
                )
        reconciled = tuple(rebuilt)
    canonical_model_sha = canonical_state_model_sha256(modified_model)
    assessments_sha = compute_support_assessments_sha256(reconciled)
    new_candidate_id = _deterministic_candidate_id(
        spec.spec_id,
        new_version,
        f"{prior_result.candidate_id}:{canonical_model_sha}:{assessments_sha}",
    )
    approval_fp = compute_approval_fingerprint(
        canonical_model_sha256=canonical_model_sha,
        support_assessments_sha256=assessments_sha,
        spec_id=spec.spec_id,
        original_text_sha256=spec.original_text_sha256,
        normalized_text_sha256=spec.normalized_text_sha256,
        candidate_id=new_candidate_id,
        candidate_version=new_version,
        limits_fingerprint=limits_fp,
    )
    return StateModelEnrichmentResult(
        candidate_id=new_candidate_id,
        parent_candidate_id=prior_result.candidate_id,
        candidate_version=new_version,
        lifecycle_state=CandidateLifecycleState.AWAITING_REVIEW,
        model=modified_model,
        validation=validation,
        element_assessments=reconciled,
        gaps=prior_result.gaps,
        approval_fingerprint=approval_fp,
        diagnostics=(),
        metadata=None,
    )
