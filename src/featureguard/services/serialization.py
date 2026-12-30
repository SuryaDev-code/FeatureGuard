"""Strict, versioned JSON serializers and deserializers for FeatureGuard domain models (M8.2)."""

from collections.abc import Mapping
from datetime import datetime
import re
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    ValidationError,
)

from featureguard.code_intel.models import (
    CodeEvidence,
    CodeLocation,
    DependencyEdge,
    DependencyKind as CodeDependencyKind,
    EvidenceOrigin,
    FieldRequiredness,
    FileRecord,
    FrameworkKind,
    MatchStrength,
    RouteEvidence,
    ScanIssue,
    ScanIssueSeverity,
    SchemaEvidence,
    SchemaField,
    SymbolEvidence,
    SymbolKind,
    TraceabilityLink,
)
from featureguard.code_intel.pipeline import CodeAnalysisResult
from featureguard.explainer.models import (
    ExplanationMetadata,
    ExplanationResult,
    RequirementExplanation,
    VerificationExplanation,
)
from featureguard.oracle.models import (
    AssertionKind,
    AssertionResult,
    AttestedCondition,
    EvidenceCitation,
    ImplementationStatus,
    InvariantVerificationResult,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.orchestrator import (
    OrchestrationDiagnostic,
    ProviderHealthStatus,
    ProviderHealthSummary,
    StageStatus,
    StageSummary,
    WorkflowStatus,
)
from featureguard.project.errors import ProjectError
from featureguard.project.models import CandidateConfig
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
from featureguard.services.errors import ServiceSerializationError
from featureguard.services.models import (
    CodeIntelServiceResult,
    DOMAIN_SERIALIZATION_VERSION,
    RunRecord,
)
from featureguard.stateflow.enrichment import (
    CandidateLifecycleState,
    ElementSupportAssessment,
    EnrichmentAuditMetadata,
    EnrichmentGap,
    ModelApprovalRecord,
    ProposalOrigin,
    SemanticSupportStatus,
    StateModelEnrichmentResult,
)
from featureguard.stateflow.models import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    ComparisonOp,
    ConstraintAttestation,
    DependencyKind,
    EntityLifecycleEffect,
    EntityLifecycleOp,
    ExpectedStatusSpec,
    FeatureDependency,
    InitialStateSetup,
    InitialValueSourceKind,
    InitialValueSpec,
    MutationOp,
    ObservationExpectation,
    SetupStepBinding,
    StateCondition,
    StateEntity,
    StateInvariant,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    StateVarType,
)
from featureguard.stateflow.validator import (
    StateModelValidationResult,
    StateValidationIssue,
    ValidationIssueSeverity,
)


_SENSITIVE_HEADER_KEYS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key", "x-auth-token"}
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# --- M3 ExpectedBehaviourSpec schemas ---

class _SourceSpanS(_Strict):
    char_start: StrictInt
    char_end: StrictInt
    line_start: StrictInt
    line_end: StrictInt
    excerpt: StrictStr


class _ClaimS(_Strict):
    text: StrictStr
    provenance: ProvenanceKind
    source_span: _SourceSpanS | None = None
    clarification_id: StrictStr | None = None


class _AmbiguityS(_Strict):
    code: StrictStr
    message: StrictStr
    question_for_user: StrictStr


class _InvariantS(_Strict):
    invariant_id: StrictStr
    description: StrictStr
    provenance: ProvenanceKind
    evaluability: EvaluabilityKind
    structured_condition: StrictStr | None = None
    source_span: _SourceSpanS | None = None


class _ClarificationS(_Strict):
    clarification_id: StrictStr
    requirement_id: StrictStr
    question: StrictStr
    answer: StrictStr
    answered_at: StrictStr


class _AtomicReqS(_Strict):
    requirement_id: StrictStr
    title: StrictStr
    actor: _ClaimS | None = None
    preconditions: list[_ClaimS] = Field(default_factory=list)
    action: _ClaimS
    expected_outcomes: list[_ClaimS] = Field(default_factory=list)
    constraints: list[_ClaimS] = Field(default_factory=list)
    invariants: list[_InvariantS] = Field(default_factory=list)
    source_span: _SourceSpanS
    status: RequirementStatus
    ambiguities: list[_AmbiguityS] = Field(default_factory=list)


class _SpecEnvelopeS(_Strict):
    schema_version: StrictStr
    spec_id: StrictStr
    original_text_sha256: StrictStr
    normalized_text_sha256: StrictStr
    requirements: list[_AtomicReqS]
    global_invariants: list[_InvariantS] = Field(default_factory=list)
    clarification_questions: list[StrictStr] = Field(default_factory=list)
    clarifications_applied: list[_ClarificationS] = Field(default_factory=list)


def _ser_span(s: SourceSpan | None) -> dict[str, Any] | None:
    if s is None:
        return None
    return {
        "char_start": s.char_start,
        "char_end": s.char_end,
        "line_start": s.line_start,
        "line_end": s.line_end,
        "excerpt": s.excerpt,
    }


def _ser_claim(c: ProvenancedClaim) -> dict[str, Any]:
    return {
        "clarification_id": c.clarification_id,
        "provenance": c.provenance.value,
        "source_span": _ser_span(c.source_span),
        "text": c.text,
    }


def _ser_inv(inv: Invariant) -> dict[str, Any]:
    return {
        "description": inv.description,
        "evaluability": inv.evaluability.value,
        "invariant_id": inv.invariant_id,
        "provenance": inv.provenance.value,
        "source_span": _ser_span(inv.source_span),
        "structured_condition": inv.structured_condition,
    }


def serialize_spec(spec: ExpectedBehaviourSpec) -> dict[str, Any]:
    """Serialize ExpectedBehaviourSpec to a strict versioned JSON-compatible dict."""
    if not isinstance(spec, ExpectedBehaviourSpec):
        raise ServiceSerializationError("spec must be an ExpectedBehaviourSpec instance.")
    return {
        "clarification_questions": list(spec.clarification_questions),
        "clarifications_applied": [
            {
                "answer": c.answer,
                "answered_at": c.answered_at.isoformat(),
                "clarification_id": c.clarification_id,
                "question": c.question,
                "requirement_id": c.requirement_id,
            }
            for c in spec.clarifications_applied
        ],
        "global_invariants": [_ser_inv(i) for i in spec.global_invariants],
        "normalized_text_sha256": spec.normalized_text_sha256,
        "original_text_sha256": spec.original_text_sha256,
        "requirements": [
            {
                "action": _ser_claim(r.action),
                "actor": _ser_claim(r.actor) if r.actor is not None else None,
                "ambiguities": [
                    {
                        "code": a.code,
                        "message": a.message,
                        "question_for_user": a.question_for_user,
                    }
                    for a in r.ambiguities
                ],
                "constraints": [_ser_claim(c) for c in r.constraints],
                "expected_outcomes": [_ser_claim(c) for c in r.expected_outcomes],
                "invariants": [_ser_inv(i) for i in r.invariants],
                "preconditions": [_ser_claim(c) for c in r.preconditions],
                "requirement_id": r.requirement_id,
                "source_span": _ser_span(r.source_span),
                "status": r.status.value,
                "title": r.title,
            }
            for r in spec.requirements
        ],
        "schema_version": DOMAIN_SERIALIZATION_VERSION,
        "spec_id": spec.spec_id,
    }


def _de_span(s: _SourceSpanS | None) -> SourceSpan | None:
    if s is None:
        return None
    return SourceSpan(s.char_start, s.char_end, s.line_start, s.line_end, s.excerpt)


def _de_claim(c: _ClaimS) -> ProvenancedClaim:
    return ProvenancedClaim(
        text=c.text,
        provenance=c.provenance,
        source_span=_de_span(c.source_span),
        clarification_id=c.clarification_id,
    )


def _de_inv(i: _InvariantS) -> Invariant:
    return Invariant(
        invariant_id=i.invariant_id,
        description=i.description,
        provenance=i.provenance,
        evaluability=i.evaluability,
        structured_condition=i.structured_condition,
        source_span=_de_span(i.source_span),
    )


def deserialize_spec(raw: Mapping[str, Any]) -> ExpectedBehaviourSpec:
    """Strictly deserialize ExpectedBehaviourSpec from a JSON dict."""
    if not isinstance(raw, Mapping):
        raise ServiceSerializationError("ExpectedBehaviourSpec payload must be a JSON object.")
    try:
        parsed = _SpecEnvelopeS.model_validate(raw)
        if parsed.schema_version != DOMAIN_SERIALIZATION_VERSION:
            raise ServiceSerializationError(
                f"Unsupported spec schema_version {parsed.schema_version!r}."
            )
        reqs = tuple(
            AtomicRequirement(
                requirement_id=r.requirement_id,
                title=r.title,
                actor=_de_claim(r.actor) if r.actor is not None else None,
                preconditions=tuple(_de_claim(c) for c in r.preconditions),
                action=_de_claim(r.action),
                expected_outcomes=tuple(_de_claim(c) for c in r.expected_outcomes),
                constraints=tuple(_de_claim(c) for c in r.constraints),
                invariants=tuple(_de_inv(i) for i in r.invariants),
                source_span=_de_span(r.source_span),  # type: ignore[arg-type]
                status=r.status,
                ambiguities=tuple(
                    AmbiguityFlag(a.code, a.message, a.question_for_user) for a in r.ambiguities
                ),
            )
            for r in parsed.requirements
        )
        clars = tuple(
            ClarificationRecord(
                clarification_id=c.clarification_id,
                requirement_id=c.requirement_id,
                question=c.question,
                answer=c.answer,
                answered_at=datetime.fromisoformat(c.answered_at),
            )
            for c in parsed.clarifications_applied
        )
        return ExpectedBehaviourSpec(
            spec_id=parsed.spec_id,
            original_text_sha256=parsed.original_text_sha256,
            normalized_text_sha256=parsed.normalized_text_sha256,
            requirements=reqs,
            global_invariants=tuple(_de_inv(i) for i in parsed.global_invariants),
            clarification_questions=tuple(parsed.clarification_questions),
            clarifications_applied=clars,
        )
    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ServiceSerializationError):
            raise
        raise ServiceSerializationError(f"Invalid ExpectedBehaviourSpec data: {exc}") from exc


# --- StateModel & StateModelEnrichmentResult schemas ---

class _ClaimRefS(_Strict):
    requirement_id: StrictStr
    claim_ref: StrictStr
    provenance: ProvenanceKind
    clarification_id: StrictStr | None = None


class _EntityS(_Strict):
    entity_id: StrictStr
    name: StrictStr
    source_claims: list[_ClaimRefS]


class _VariableS(_Strict):
    var_id: StrictStr
    entity_name: StrictStr
    name: StrictStr
    var_type: StateVarType
    source_claims: list[_ClaimRefS]
    allowed_values: list[StrictStr] = Field(default_factory=list)


class _ConditionS(_Strict):
    condition_id: StrictStr
    var_id: StrictStr
    operator: ComparisonOp
    expected_value: Any = None
    source_claim: _ClaimRefS


class _MutationS(_Strict):
    mutation_id: StrictStr
    var_id: StrictStr
    operation: MutationOp
    source_claim: _ClaimRefS
    operand: StrictStr | StrictInt | StrictFloat | StrictBool | None = None


class _LifecycleS(_Strict):
    entity_name: StrictStr
    operation: EntityLifecycleOp
    source_claim: _ClaimRefS
    id_var_id: StrictStr | None = None


class _ExpectedStatusS(_Strict):
    status_code: StrictInt
    source_claim: _ClaimRefS


class _ObsExpectationS(_Strict):
    kind: AssertionKind
    source_claim: _ClaimRefS | None = None
    json_path: StrictStr | None = None
    var_name: StrictStr | None = None
    expected: Any = None


class _ConstraintAttestationS(_Strict):
    claim_ref: StrictStr
    source_claim: _ClaimRefS
    request_sha256: StrictStr
    rationale: StrictStr = ""
    claim_text: StrictStr = ""
    request_summary: dict[str, Any] = Field(default_factory=dict)


class _TransitionS(_Strict):
    transition_id: StrictStr
    name: StrictStr
    entity_name: StrictStr | None = None
    action_claim: _ClaimRefS
    actor_claim: _ClaimRefS | None = None
    actor_label: StrictStr | None = None
    preconditions: list[_ConditionS] = Field(default_factory=list)
    mutations: list[_MutationS] = Field(default_factory=list)
    lifecycle_effect: _LifecycleS | None = None
    postconditions: list[_ConditionS] = Field(default_factory=list)
    expected_statuses: list[_ExpectedStatusS] = Field(default_factory=list)
    expected_observations: list[_ObsExpectationS] = Field(default_factory=list)
    unspecified_details: list[StrictStr] = Field(default_factory=list)
    constraint_attestations: list[_ConstraintAttestationS] = Field(default_factory=list)


class _StateInvariantS(_Strict):
    invariant_id: StrictStr
    description: StrictStr
    source_claim: _ClaimRefS
    condition: _ConditionS | None = None


class _DependencyS(_Strict):
    dependency_id: StrictStr
    producer_transition_id: StrictStr
    consumer_transition_id: StrictStr
    shared_var_id: StrictStr
    kind: DependencyKind
    supporting_claims: list[_ClaimRefS]


class _StateModelS(_Strict):
    model_id: StrictStr
    spec_id: StrictStr
    entities: list[_EntityS] = Field(default_factory=list)
    variables: list[_VariableS] = Field(default_factory=list)
    transitions: list[_TransitionS] = Field(default_factory=list)
    invariants: list[_StateInvariantS] = Field(default_factory=list)
    dependencies: list[_DependencyS] = Field(default_factory=list)
    unresolved_gaps: list[StrictStr] = Field(default_factory=list)


class _ValidationIssueS(_Strict):
    code: StrictStr
    severity: ValidationIssueSeverity
    element_kind: StrictStr
    element_id: StrictStr
    message: StrictStr


class _ValidationResS(_Strict):
    is_valid: StrictBool
    is_fully_authoritative: StrictBool
    issues: list[_ValidationIssueS] = Field(default_factory=list)


class _AssessmentS(_Strict):
    element_kind: StrictStr
    element_id: StrictStr
    source_claims: list[_ClaimRefS]
    proposal_origin: ProposalOrigin
    semantic_support: SemanticSupportStatus
    support_explanation: StrictStr = ""
    unresolved_diagnostic: StrictStr | None = None


class _GapS(_Strict):
    requirement_id: StrictStr
    claim_ref: StrictStr
    code: StrictStr
    reason: StrictStr


class _AuditMetaS(_Strict):
    prompt_version: StrictStr
    schema_version: StrictStr
    canonicalization_version: StrictStr
    state_model_schema_version: StrictStr
    stateflow_validator_version: StrictStr
    limits_fingerprint: StrictStr
    spec_id: StrictStr
    original_text_sha256: StrictStr
    normalized_text_sha256: StrictStr
    provider: StrictStr
    model: StrictStr
    candidate_id: StrictStr
    candidate_version: StrictInt
    canonical_model_sha256: StrictStr | None = None
    support_assessments_sha256: StrictStr | None = None
    approval_fingerprint: StrictStr | None = None
    repair_attempts_used: StrictInt
    lifecycle_state: CandidateLifecycleState
    generated_at: StrictStr


class _EnrichmentEnvelopeS(_Strict):
    schema_version: StrictStr
    candidate_id: StrictStr
    parent_candidate_id: StrictStr | None = None
    candidate_version: StrictInt
    lifecycle_state: CandidateLifecycleState
    model: _StateModelS | None = None
    validation: _ValidationResS | None = None
    element_assessments: list[_AssessmentS] = Field(default_factory=list)
    gaps: list[_GapS] = Field(default_factory=list)
    approval_fingerprint: StrictStr | None = None
    diagnostics: list[StrictStr] = Field(default_factory=list)
    metadata: _AuditMetaS | None = None


def _unfreeze(v: Any) -> Any:
    if isinstance(v, Mapping):
        return {k: _unfreeze(val) for k, val in v.items()}
    if isinstance(v, tuple):
        return [_unfreeze(i) for i in v]
    return v


def _ser_cref(r: ClaimSourceRef) -> dict[str, Any]:
    return {
        "claim_ref": r.claim_ref,
        "clarification_id": r.clarification_id,
        "provenance": r.provenance.value,
        "requirement_id": r.requirement_id,
    }


def _ser_cond(c: StateCondition) -> dict[str, Any]:
    return {
        "condition_id": c.condition_id,
        "expected_value": _unfreeze(c.expected_value),
        "operator": c.operator.value,
        "source_claim": _ser_cref(c.source_claim),
        "var_id": c.var_id,
    }


def _ser_model(m: StateModel) -> dict[str, Any]:
    return {
        "dependencies": [
            {
                "consumer_transition_id": d.consumer_transition_id,
                "dependency_id": d.dependency_id,
                "kind": d.kind.value,
                "producer_transition_id": d.producer_transition_id,
                "shared_var_id": d.shared_var_id,
                "supporting_claims": [_ser_cref(c) for c in d.supporting_claims],
            }
            for d in m.dependencies
        ],
        "entities": [
            {
                "entity_id": e.entity_id,
                "name": e.name,
                "source_claims": [_ser_cref(c) for c in e.source_claims],
            }
            for e in m.entities
        ],
        "invariants": [
            {
                "condition": _ser_cond(i.condition) if i.condition is not None else None,
                "description": i.description,
                "invariant_id": i.invariant_id,
                "source_claim": _ser_cref(i.source_claim),
            }
            for i in m.invariants
        ],
        "model_id": m.model_id,
        "spec_id": m.spec_id,
        "transitions": [
            {
                "action_claim": _ser_cref(t.action_claim),
                "actor_claim": _ser_cref(t.actor_claim) if t.actor_claim is not None else None,
                "actor_label": t.actor_label,
                "entity_name": t.entity_name,
                "expected_observations": [
                    {
                        "expected": _unfreeze(o.expected),
                        "json_path": o.json_path,
                        "kind": o.kind.value,
                        "source_claim": _ser_cref(o.source_claim) if o.source_claim is not None else None,
                        "var_name": o.var_name,
                    }
                    for o in t.expected_observations
                ],
                "expected_statuses": [
                    {"source_claim": _ser_cref(s.source_claim), "status_code": s.status_code}
                    for s in t.expected_statuses
                ],
                "lifecycle_effect": (
                    {
                        "entity_name": t.lifecycle_effect.entity_name,
                        "id_var_id": t.lifecycle_effect.id_var_id,
                        "operation": t.lifecycle_effect.operation.value,
                        "source_claim": _ser_cref(t.lifecycle_effect.source_claim),
                    }
                    if t.lifecycle_effect is not None
                    else None
                ),
                "mutations": [
                    {
                        "mutation_id": mu.mutation_id,
                        "operand": mu.operand,
                        "operation": mu.operation.value,
                        "source_claim": _ser_cref(mu.source_claim),
                        "var_id": mu.var_id,
                    }
                    for mu in t.mutations
                ],
                "name": t.name,
                "postconditions": [_ser_cond(c) for c in t.postconditions],
                "preconditions": [_ser_cond(c) for c in t.preconditions],
                "transition_id": t.transition_id,
                "unspecified_details": list(t.unspecified_details),
                **(
                    {
                        "constraint_attestations": [
                            {
                                "claim_ref": att.claim_ref,
                                "claim_text": att.claim_text,
                                "rationale": att.rationale,
                                "request_sha256": att.request_sha256,
                                "request_summary": _unfreeze(att.request_summary),
                                "source_claim": _ser_cref(att.source_claim),
                            }
                            for att in t.constraint_attestations
                        ]
                    }
                    if t.constraint_attestations
                    else {}
                ),
            }
            for t in m.transitions
        ],
        "unresolved_gaps": list(m.unresolved_gaps),
        "variables": [
            {
                "allowed_values": list(v.allowed_values),
                "entity_name": v.entity_name,
                "name": v.name,
                "source_claims": [_ser_cref(c) for c in v.source_claims],
                "var_id": v.var_id,
                "var_type": v.var_type.value,
            }
            for v in m.variables
        ],
    }


def serialize_enrichment_result(res: StateModelEnrichmentResult) -> dict[str, Any]:
    """Serialize StateModelEnrichmentResult to a strict versioned JSON-compatible dict."""
    if not isinstance(res, StateModelEnrichmentResult):
        raise ServiceSerializationError("res must be a StateModelEnrichmentResult.")
    meta = res.metadata
    return {
        "approval_fingerprint": res.approval_fingerprint,
        "candidate_id": res.candidate_id,
        "candidate_version": res.candidate_version,
        "diagnostics": list(res.diagnostics),
        "element_assessments": [
            {
                "element_id": a.element_id,
                "element_kind": a.element_kind,
                "proposal_origin": a.proposal_origin.value,
                "semantic_support": a.semantic_support.value,
                "source_claims": [_ser_cref(c) for c in a.source_claims],
                "support_explanation": a.support_explanation,
                "unresolved_diagnostic": a.unresolved_diagnostic,
            }
            for a in res.element_assessments
        ],
        "gaps": [
            {
                "claim_ref": g.claim_ref,
                "code": g.code,
                "reason": g.reason,
                "requirement_id": g.requirement_id,
            }
            for g in res.gaps
        ],
        "lifecycle_state": res.lifecycle_state.value,
        "metadata": (
            {
                "approval_fingerprint": meta.approval_fingerprint,
                "candidate_id": meta.candidate_id,
                "candidate_version": meta.candidate_version,
                "canonical_model_sha256": meta.canonical_model_sha256,
                "canonicalization_version": meta.canonicalization_version,
                "generated_at": meta.generated_at.isoformat(),
                "lifecycle_state": meta.lifecycle_state.value,
                "limits_fingerprint": meta.limits_fingerprint,
                "model": meta.model,
                "normalized_text_sha256": meta.normalized_text_sha256,
                "original_text_sha256": meta.original_text_sha256,
                "prompt_version": meta.prompt_version,
                "provider": meta.provider,
                "repair_attempts_used": meta.repair_attempts_used,
                "schema_version": meta.schema_version,
                "spec_id": meta.spec_id,
                "state_model_schema_version": meta.state_model_schema_version,
                "stateflow_validator_version": meta.stateflow_validator_version,
                "support_assessments_sha256": meta.support_assessments_sha256,
            }
            if meta is not None
            else None
        ),
        "model": _ser_model(res.model) if res.model is not None else None,
        "parent_candidate_id": res.parent_candidate_id,
        "schema_version": DOMAIN_SERIALIZATION_VERSION,
        "validation": (
            {
                "is_fully_authoritative": res.validation.is_fully_authoritative,
                "is_valid": res.validation.is_valid,
                "issues": [
                    {
                        "code": i.code,
                        "element_id": i.element_id,
                        "element_kind": i.element_kind,
                        "message": i.message,
                        "severity": i.severity.value,
                    }
                    for i in res.validation.issues
                ],
            }
            if res.validation is not None
            else None
        ),
    }


def _de_cref(c: _ClaimRefS) -> ClaimSourceRef:
    return ClaimSourceRef(c.requirement_id, c.claim_ref, c.provenance, c.clarification_id)


def _de_cond(c: _ConditionS) -> StateCondition:
    return StateCondition(c.condition_id, c.var_id, c.operator, c.expected_value, _de_cref(c.source_claim))


def _de_model(m: _StateModelS) -> StateModel:
    return StateModel(
        model_id=m.model_id,
        spec_id=m.spec_id,
        entities=tuple(
            StateEntity(e.entity_id, e.name, tuple(_de_cref(c) for c in e.source_claims))
            for e in m.entities
        ),
        variables=tuple(
            StateVariable(
                v.var_id,
                v.entity_name,
                v.name,
                v.var_type,
                tuple(_de_cref(c) for c in v.source_claims),
                tuple(v.allowed_values),
            )
            for v in m.variables
        ),
        transitions=tuple(
            StateTransition(
                transition_id=t.transition_id,
                name=t.name,
                entity_name=t.entity_name,
                action_claim=_de_cref(t.action_claim),
                actor_claim=_de_cref(t.actor_claim) if t.actor_claim is not None else None,
                actor_label=t.actor_label,
                preconditions=tuple(_de_cond(c) for c in t.preconditions),
                mutations=tuple(
                    StateMutation(
                        mu.mutation_id, mu.var_id, mu.operation, _de_cref(mu.source_claim), mu.operand
                    )
                    for mu in t.mutations
                ),
                lifecycle_effect=(
                    EntityLifecycleEffect(
                        t.lifecycle_effect.entity_name,
                        t.lifecycle_effect.operation,
                        _de_cref(t.lifecycle_effect.source_claim),
                        t.lifecycle_effect.id_var_id,
                    )
                    if t.lifecycle_effect is not None
                    else None
                ),
                postconditions=tuple(_de_cond(c) for c in t.postconditions),
                expected_statuses=tuple(
                    ExpectedStatusSpec(s.status_code, _de_cref(s.source_claim))
                    for s in t.expected_statuses
                ),
                expected_observations=tuple(
                    ObservationExpectation(
                        o.kind,
                        _de_cref(o.source_claim) if o.source_claim is not None else None,
                        o.json_path,
                        o.var_name,
                        o.expected,
                    )
                    for o in t.expected_observations
                ),
                unspecified_details=tuple(t.unspecified_details),
                constraint_attestations=tuple(
                    ConstraintAttestation(
                        claim_ref=att.claim_ref,
                        source_claim=_de_cref(att.source_claim),
                        request_sha256=att.request_sha256,
                        rationale=att.rationale,
                        claim_text=att.claim_text,
                        request_summary=att.request_summary,
                    )
                    for att in t.constraint_attestations
                ),
            )
            for t in m.transitions
        ),
        invariants=tuple(
            StateInvariant(
                i.invariant_id,
                i.description,
                _de_cref(i.source_claim),
                _de_cond(i.condition) if i.condition is not None else None,
            )
            for i in m.invariants
        ),
        dependencies=tuple(
            FeatureDependency(
                d.dependency_id,
                d.producer_transition_id,
                d.consumer_transition_id,
                d.shared_var_id,
                d.kind,
                tuple(_de_cref(c) for c in d.supporting_claims),
            )
            for d in m.dependencies
        ),
        unresolved_gaps=tuple(m.unresolved_gaps),
    )


def deserialize_enrichment_result(raw: Mapping[str, Any]) -> StateModelEnrichmentResult:
    """Strictly deserialize StateModelEnrichmentResult from a JSON dict."""
    if not isinstance(raw, Mapping):
        raise ServiceSerializationError("Enrichment payload must be a JSON object.")
    try:
        p = _EnrichmentEnvelopeS.model_validate(raw)
        if p.schema_version != DOMAIN_SERIALIZATION_VERSION:
            raise ServiceSerializationError(
                f"Unsupported enrichment schema_version {p.schema_version!r}."
            )
        meta = (
            EnrichmentAuditMetadata(
                prompt_version=p.metadata.prompt_version,
                schema_version=p.metadata.schema_version,
                canonicalization_version=p.metadata.canonicalization_version,
                state_model_schema_version=p.metadata.state_model_schema_version,
                stateflow_validator_version=p.metadata.stateflow_validator_version,
                limits_fingerprint=p.metadata.limits_fingerprint,
                spec_id=p.metadata.spec_id,
                original_text_sha256=p.metadata.original_text_sha256,
                normalized_text_sha256=p.metadata.normalized_text_sha256,
                provider=p.metadata.provider,
                model=p.metadata.model,
                candidate_id=p.metadata.candidate_id,
                candidate_version=p.metadata.candidate_version,
                canonical_model_sha256=p.metadata.canonical_model_sha256,
                support_assessments_sha256=p.metadata.support_assessments_sha256,
                approval_fingerprint=p.metadata.approval_fingerprint,
                repair_attempts_used=p.metadata.repair_attempts_used,
                lifecycle_state=p.metadata.lifecycle_state,
                generated_at=datetime.fromisoformat(p.metadata.generated_at),
            )
            if p.metadata is not None
            else None
        )
        val = (
            StateModelValidationResult(
                is_valid=p.validation.is_valid,
                is_fully_authoritative=p.validation.is_fully_authoritative,
                issues=tuple(
                    StateValidationIssue(i.code, i.severity, i.element_kind, i.element_id, i.message)
                    for i in p.validation.issues
                ),
            )
            if p.validation is not None
            else None
        )
        return StateModelEnrichmentResult(
            candidate_id=p.candidate_id,
            parent_candidate_id=p.parent_candidate_id,
            candidate_version=p.candidate_version,
            lifecycle_state=p.lifecycle_state,
            model=_de_model(p.model) if p.model is not None else None,
            validation=val,
            element_assessments=tuple(
                ElementSupportAssessment(
                    element_kind=a.element_kind,
                    element_id=a.element_id,
                    source_claims=tuple(_de_cref(c) for c in a.source_claims),
                    proposal_origin=a.proposal_origin,
                    semantic_support=a.semantic_support,
                    support_explanation=a.support_explanation,
                    unresolved_diagnostic=a.unresolved_diagnostic,
                )
                for a in p.element_assessments
            ),
            gaps=tuple(EnrichmentGap(g.requirement_id, g.claim_ref, g.code, g.reason) for g in p.gaps),
            approval_fingerprint=p.approval_fingerprint,
            diagnostics=tuple(p.diagnostics),
            metadata=meta,
        )
    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ServiceSerializationError):
            raise
        raise ServiceSerializationError(f"Invalid StateModelEnrichmentResult data: {exc}") from exc


# --- ModelApprovalRecord ---

class _ApprovalEnvelopeS(_Strict):
    schema_version: StrictStr
    candidate_id: StrictStr
    parent_candidate_id: StrictStr | None = None
    candidate_version: StrictInt
    canonicalization_version: StrictStr
    approval_fingerprint: StrictStr
    canonical_model_sha256: StrictStr
    support_assessments_sha256: StrictStr
    spec_id: StrictStr
    original_text_sha256: StrictStr
    normalized_text_sha256: StrictStr
    state_model_schema_version: StrictStr
    stateflow_validator_version: StrictStr
    limits_fingerprint: StrictStr
    review_status: CandidateLifecycleState
    reviewer_id: StrictStr
    reviewed_at: StrictStr
    notes: StrictStr = ""


def serialize_approval_record(rec: ModelApprovalRecord) -> dict[str, Any]:
    """Serialize ModelApprovalRecord to a strict versioned JSON-compatible dict."""
    if not isinstance(rec, ModelApprovalRecord):
        raise ServiceSerializationError("rec must be a ModelApprovalRecord.")
    return {
        "approval_fingerprint": rec.approval_fingerprint,
        "candidate_id": rec.candidate_id,
        "candidate_version": rec.candidate_version,
        "canonical_model_sha256": rec.canonical_model_sha256,
        "canonicalization_version": rec.canonicalization_version,
        "limits_fingerprint": rec.limits_fingerprint,
        "normalized_text_sha256": rec.normalized_text_sha256,
        "notes": rec.notes,
        "original_text_sha256": rec.original_text_sha256,
        "parent_candidate_id": rec.parent_candidate_id,
        "review_status": rec.review_status.value,
        "reviewed_at": rec.reviewed_at.isoformat(),
        "reviewer_id": rec.reviewer_id,
        "schema_version": DOMAIN_SERIALIZATION_VERSION,
        "spec_id": rec.spec_id,
        "state_model_schema_version": rec.state_model_schema_version,
        "stateflow_validator_version": rec.stateflow_validator_version,
        "support_assessments_sha256": rec.support_assessments_sha256,
    }


def deserialize_approval_record(raw: Mapping[str, Any]) -> ModelApprovalRecord:
    """Strictly deserialize ModelApprovalRecord (callers must still verify via diagnose_approval_record)."""
    if not isinstance(raw, Mapping):
        raise ServiceSerializationError("Approval payload must be a JSON object.")
    try:
        p = _ApprovalEnvelopeS.model_validate(raw)
        if p.schema_version != DOMAIN_SERIALIZATION_VERSION:
            raise ServiceSerializationError(
                f"Unsupported approval schema_version {p.schema_version!r}."
            )
        return ModelApprovalRecord(
            candidate_id=p.candidate_id,
            parent_candidate_id=p.parent_candidate_id,
            candidate_version=p.candidate_version,
            canonicalization_version=p.canonicalization_version,
            approval_fingerprint=p.approval_fingerprint,
            canonical_model_sha256=p.canonical_model_sha256,
            support_assessments_sha256=p.support_assessments_sha256,
            spec_id=p.spec_id,
            original_text_sha256=p.original_text_sha256,
            normalized_text_sha256=p.normalized_text_sha256,
            state_model_schema_version=p.state_model_schema_version,
            stateflow_validator_version=p.stateflow_validator_version,
            limits_fingerprint=p.limits_fingerprint,
            review_status=p.review_status,
            reviewer_id=p.reviewer_id,
            reviewed_at=datetime.fromisoformat(p.reviewed_at),
            notes=p.notes,
        )
    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ServiceSerializationError):
            raise
        raise ServiceSerializationError(f"Invalid ModelApprovalRecord data: {exc}") from exc


# --- ActionBinding & InitialStateSetup ---

class _SetupStepS(_Strict):
    setup_step_id: StrictStr
    method: StrictStr
    path: StrictStr
    headers: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    body: Any = None
    extract_vars: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    verification_checks: list[_ObsExpectationS] = Field(default_factory=list)


class _ActionBindingS(_Strict):
    transition_id: StrictStr
    method: StrictStr
    path_template: StrictStr
    query_params: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    headers: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    body_template: Any = None
    extract_vars: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    state_observe_step: _SetupStepS | None = None
    origin: BindingOrigin = BindingOrigin.CODE_INTEL_SUGGESTED
    approval_status: BindingApprovalStatus = BindingApprovalStatus.PENDING_APPROVAL
    env_refs: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    non_secret_env_refs: list[StrictStr] = Field(default_factory=list)


class _BindingsEnvelopeS(_Strict):
    schema_version: StrictStr
    bindings: dict[StrictStr, _ActionBindingS]


class _InitialValS(_Strict):
    var_id: StrictStr
    value: StrictStr | StrictInt | StrictFloat | StrictBool | None = None
    source_kind: InitialValueSourceKind
    source_claim: _ClaimRefS | None = None
    fixture_id: StrictStr | None = None


class _SetupEnvelopeS(_Strict):
    schema_version: StrictStr
    setup_id: StrictStr
    initial_values: list[_InitialValS] = Field(default_factory=list)
    setup_steps: list[_SetupStepS] = Field(default_factory=list)
    observe_steps: list[_SetupStepS] = Field(default_factory=list)


_PLACEHOLDER_HEADER_RE = re.compile(r"^(?:Bearer\s+)?\{\{[A-Za-z0-9_.-]+\}\}$", re.IGNORECASE)


def _check_no_plaintext_binding_secrets(headers: Mapping[str, str]) -> None:
    for k, v in headers.items():
        if k.strip().lower() in _SENSITIVE_HEADER_KEYS:
            stripped = v.strip()
            if not _PLACEHOLDER_HEADER_RE.match(stripped):
                raise ServiceSerializationError(
                    f"Plaintext credential in header {k!r} cannot be persisted; use '{{{{var}}}}' placeholder."
                )


def _ser_setup_step(s: SetupStepBinding) -> dict[str, Any]:
    _check_no_plaintext_binding_secrets(s.headers)
    return {
        "body": _unfreeze(s.body),
        "extract_vars": dict(s.extract_vars),
        "headers": dict(s.headers),
        "method": s.method,
        "path": s.path,
        "setup_step_id": s.setup_step_id,
        "verification_checks": [
            {
                "expected": _unfreeze(o.expected),
                "json_path": o.json_path,
                "kind": o.kind.value,
                "source_claim": _ser_cref(o.source_claim) if o.source_claim is not None else None,
                "var_name": o.var_name,
            }
            for o in s.verification_checks
        ],
    }


def serialize_action_bindings(bindings: Mapping[str, ActionBinding]) -> dict[str, Any]:
    """Serialize ActionBinding mapping without allowing plaintext sensitive headers."""
    if not isinstance(bindings, Mapping):
        raise ServiceSerializationError("bindings must be a Mapping[str, ActionBinding].")
    out: dict[str, Any] = {}
    for tid, b in sorted(bindings.items()):
        if not isinstance(b, ActionBinding):
            raise ServiceSerializationError("bindings values must be ActionBinding instances.")
        _check_no_plaintext_binding_secrets(b.headers)
        entry: dict[str, Any] = {
            "approval_status": b.approval_status.value,
            "body_template": _unfreeze(b.body_template),
            "extract_vars": dict(b.extract_vars),
            "headers": dict(b.headers),
            "method": b.method,
            "origin": b.origin.value,
            "path_template": b.path_template,
            "query_params": dict(b.query_params),
            "state_observe_step": (
                _ser_setup_step(b.state_observe_step) if b.state_observe_step is not None else None
            ),
            "transition_id": b.transition_id,
        }
        if b.env_refs:
            entry["env_refs"] = dict(b.env_refs)
        if b.non_secret_env_refs:
            entry["non_secret_env_refs"] = list(b.non_secret_env_refs)
        out[tid] = entry
    return {"bindings": out, "schema_version": DOMAIN_SERIALIZATION_VERSION}


def _de_setup_step(s: _SetupStepS) -> SetupStepBinding:
    return SetupStepBinding(
        setup_step_id=s.setup_step_id,
        method=s.method,
        path=s.path,
        headers=s.headers,
        body=s.body,
        extract_vars=s.extract_vars,
        verification_checks=tuple(
            ObservationExpectation(
                o.kind,
                _de_cref(o.source_claim) if o.source_claim is not None else None,
                o.json_path,
                o.var_name,
                o.expected,
            )
            for o in s.verification_checks
        ),
    )


def deserialize_action_bindings(raw: Mapping[str, Any]) -> dict[str, ActionBinding]:
    """Strictly deserialize ActionBinding mapping."""
    if not isinstance(raw, Mapping):
        raise ServiceSerializationError("ActionBindings payload must be a JSON object.")
    try:
        p = _BindingsEnvelopeS.model_validate(raw)
        if p.schema_version != DOMAIN_SERIALIZATION_VERSION:
            raise ServiceSerializationError(
                f"Unsupported bindings schema_version {p.schema_version!r}."
            )
        return {
            k: ActionBinding(
                transition_id=b.transition_id,
                method=b.method,
                path_template=b.path_template,
                query_params=b.query_params,
                headers=b.headers,
                body_template=b.body_template,
                extract_vars=b.extract_vars,
                state_observe_step=(
                    _de_setup_step(b.state_observe_step) if b.state_observe_step is not None else None
                ),
                origin=b.origin,
                approval_status=b.approval_status,
                env_refs=b.env_refs,
                non_secret_env_refs=tuple(b.non_secret_env_refs),
            )
            for k, b in p.bindings.items()
        }
    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ServiceSerializationError):
            raise
        raise ServiceSerializationError(f"Invalid ActionBindings data: {exc}") from exc


def serialize_initial_setup(setup: InitialStateSetup) -> dict[str, Any]:
    """Serialize InitialStateSetup to a strict versioned JSON-compatible dict."""
    if not isinstance(setup, InitialStateSetup):
        raise ServiceSerializationError("setup must be an InitialStateSetup.")
    return {
        "initial_values": [
            {
                "fixture_id": iv.fixture_id,
                "source_claim": _ser_cref(iv.source_claim) if iv.source_claim is not None else None,
                "source_kind": iv.source_kind.value,
                "value": iv.value,
                "var_id": iv.var_id,
            }
            for iv in setup.initial_values
        ],
        "observe_steps": [_ser_setup_step(s) for s in setup.observe_steps],
        "schema_version": DOMAIN_SERIALIZATION_VERSION,
        "setup_id": setup.setup_id,
        "setup_steps": [_ser_setup_step(s) for s in setup.setup_steps],
    }


def deserialize_initial_setup(raw: Mapping[str, Any]) -> InitialStateSetup:
    """Strictly deserialize InitialStateSetup."""
    if not isinstance(raw, Mapping):
        raise ServiceSerializationError("InitialStateSetup payload must be a JSON object.")
    try:
        p = _SetupEnvelopeS.model_validate(raw)
        if p.schema_version != DOMAIN_SERIALIZATION_VERSION:
            raise ServiceSerializationError(
                f"Unsupported setup schema_version {p.schema_version!r}."
            )
        return InitialStateSetup(
            setup_id=p.setup_id,
            initial_values=tuple(
                InitialValueSpec(
                    var_id=iv.var_id,
                    value=iv.value,
                    source_kind=iv.source_kind,
                    source_claim=_de_cref(iv.source_claim) if iv.source_claim is not None else None,
                    fixture_id=iv.fixture_id,
                )
                for iv in p.initial_values
            ),
            setup_steps=tuple(_de_setup_step(s) for s in p.setup_steps),
            observe_steps=tuple(_de_setup_step(s) for s in p.observe_steps),
        )
    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ServiceSerializationError):
            raise
        raise ServiceSerializationError(f"Invalid InitialStateSetup data: {exc}") from exc


# --- VerificationReport, ExplanationResult, and RunRecord ---

class _EvidenceCitationS(_Strict):
    sequence_id: StrictStr
    step_id: StrictStr | None = None
    status_code: StrictInt | None = None
    error: StrictStr | None = None
    aborted: StrictBool = False
    detail: StrictStr = ""


class _AssertionResultS(_Strict):
    assertion_id: StrictStr
    claim_ref: StrictStr
    verdict: OracleVerdictKind
    reason: StrictStr
    evidence: _EvidenceCitationS | None = None
    redacted_placeholder_observed: StrictBool = False


class _InvariantResultS(_Strict):
    invariant_id: StrictStr
    requirement_id: StrictStr | None = None
    description: StrictStr
    provenance: ProvenanceKind
    evaluability: EvaluabilityKind
    evaluation_basis: StrictStr
    verdict: OracleVerdictKind
    assertion_results: list[_AssertionResultS] = Field(default_factory=list)
    reason: StrictStr = ""


class _AttestedConditionS(_Strict):
    claim_ref: StrictStr
    requirement_id: StrictStr
    reviewer_id: StrictStr
    request_sha256: StrictStr
    claim_text: StrictStr = ""
    rationale: StrictStr = ""


class _ReqVerResultS(_Strict):
    requirement_id: StrictStr
    title: StrictStr
    spec_status: RequirementStatus
    verdict: OracleVerdictKind
    implementation_status: ImplementationStatus
    authoritative_claim_count: StrictInt
    non_authoritative_claim_count: StrictInt
    setup_assertion_results: list[_AssertionResultS] = Field(default_factory=list)
    target_assertion_results: list[_AssertionResultS] = Field(default_factory=list)
    invariant_results: list[_InvariantResultS] = Field(default_factory=list)
    unmapped_authoritative_claims: list[StrictStr] = Field(default_factory=list)
    summary: StrictStr = ""
    attested_conditions: list[_AttestedConditionS] = Field(default_factory=list)


class _VerificationReportS(_Strict):
    schema_version: StrictStr
    report_id: StrictStr
    spec_id: StrictStr
    original_text_sha256: StrictStr
    normalized_text_sha256: StrictStr
    run_id: StrictStr | None = None
    requirement_results: list[_ReqVerResultS]
    global_invariant_results: list[_InvariantResultS] = Field(default_factory=list)
    overall_verdict: OracleVerdictKind
    counts_by_verdict: dict[StrictStr, StrictInt]
    trace_sequence_ids: list[StrictStr] = Field(default_factory=list)
    generated_at: StrictStr


class _ReqExplanationS(_Strict):
    requirement_id: StrictStr
    reported_status: ImplementationStatus
    explanation: StrictStr
    supporting_evidence_refs: list[StrictStr] = Field(default_factory=list)
    missing_evidence_notes: list[StrictStr] = Field(default_factory=list)


class _VerificationExplanationS(_Strict):
    workflow_id: StrictStr
    overall_verdict: OracleVerdictKind
    summary: StrictStr
    requirement_explanations: list[_ReqExplanationS] = Field(default_factory=list)
    limitations: list[StrictStr] = Field(default_factory=list)
    recommended_investigations: list[StrictStr] = Field(default_factory=list)
    evidence_coverage_notes: list[StrictStr] = Field(default_factory=list)


class _ExplanationMetaS(_Strict):
    prompt_version: StrictStr
    schema_version: StrictStr
    provider: StrictStr
    model: StrictStr
    repair_attempts_used: StrictInt
    input_truncated: StrictBool
    generated_at: StrictStr


class _ExplanationResultS(_Strict):
    schema_version: StrictStr
    succeeded: StrictBool
    explanation: _VerificationExplanationS | None = None
    metadata: _ExplanationMetaS | None = None
    diagnostic_code: StrictStr
    message: StrictStr = ""


class _HealthSummaryS(_Strict):
    operation: StrictStr
    provider_type: StrictStr
    requested_model: StrictStr | None = None
    health_check_supported: StrictBool
    status: ProviderHealthStatus
    server_reachable: StrictBool | None = None
    model_available: StrictBool | None = None
    diagnostic_code: StrictStr


class _StageSummaryS(_Strict):
    stage: StrictStr
    status: StageStatus
    message: StrictStr
    issue_codes: list[StrictStr] = Field(default_factory=list)


class _OrchDiagS(_Strict):
    code: StrictStr
    severity: ValidationIssueSeverity
    module: StrictStr
    target_id: StrictStr | None = None
    requirement_id: StrictStr | None = None
    scenario_id: StrictStr | None = None
    message: StrictStr = ""


class _RunRecordS(_Strict):
    schema_version: StrictStr
    workflow_id: StrictStr
    project_id: StrictStr
    status: WorkflowStatus
    spec_id: StrictStr | None = None
    spec_hashes: list[StrictStr] | None = None
    candidate_id: StrictStr | None = None
    candidate_version: StrictInt | None = None
    approval_fingerprint: StrictStr | None = None
    model_approval_verified: StrictBool | None = None
    provider_health_summaries: list[_HealthSummaryS] = Field(default_factory=list)
    stage_summaries: list[_StageSummaryS] = Field(default_factory=list)
    verification_report: _VerificationReportS | None = None
    explanation_requested: StrictBool = False
    explanation_result: _ExplanationResultS | None = None
    diagnostics: list[_OrchDiagS] = Field(default_factory=list)
    recorded_at: StrictStr
    candidate_config_name: StrictStr | None = None
    candidate_config_fingerprint: StrictStr | None = None
    assertion_meta_ref: StrictStr | None = None
    assertion_meta_sha256: StrictStr | None = None


class _CandidateConfigS(_Strict):
    schema_version: StrictStr
    candidate_name: StrictStr
    description: StrictStr = ""
    target_base_url: StrictStr | None = None
    allow_loopback: StrictBool = True
    allow_private_network: StrictBool = False
    spec_name: StrictStr | None = None
    env_refs: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    non_secret_env_refs: list[StrictStr] = Field(default_factory=list)
    created_at: StrictStr
    updated_at: StrictStr
    config_fingerprint: StrictStr


def serialize_candidate_config(cfg: CandidateConfig) -> dict[str, Any]:
    """Serialize CandidateConfig without ever embedding resolved secret values."""
    if not isinstance(cfg, CandidateConfig):
        raise ServiceSerializationError("cfg must be a CandidateConfig instance.")
    return {
        "allow_loopback": cfg.allow_loopback,
        "allow_private_network": cfg.allow_private_network,
        "candidate_name": cfg.candidate_name,
        "config_fingerprint": cfg.config_fingerprint,
        "created_at": cfg.created_at.isoformat(),
        "description": cfg.description,
        "env_refs": {k: cfg.env_refs[k] for k in sorted(cfg.env_refs)},
        "non_secret_env_refs": list(cfg.non_secret_env_refs),
        "schema_version": cfg.schema_version,
        "spec_name": cfg.spec_name,
        "target_base_url": cfg.target_base_url,
        "updated_at": cfg.updated_at.isoformat(),
    }


def deserialize_candidate_config(raw: Mapping[str, Any]) -> CandidateConfig:
    """Strictly deserialize CandidateConfig and verify its configuration fingerprint."""
    if not isinstance(raw, Mapping):
        raise ServiceSerializationError("CandidateConfig payload must be a JSON object.")
    try:
        p = _CandidateConfigS.model_validate(raw)
        if p.schema_version != DOMAIN_SERIALIZATION_VERSION:
            raise ServiceSerializationError(
                f"Unsupported CandidateConfig schema_version {p.schema_version!r}."
            )
        return CandidateConfig(
            candidate_name=p.candidate_name,
            description=p.description,
            target_base_url=p.target_base_url,
            allow_loopback=p.allow_loopback,
            allow_private_network=p.allow_private_network,
            spec_name=p.spec_name,
            env_refs=p.env_refs,
            non_secret_env_refs=tuple(p.non_secret_env_refs),
            schema_version=p.schema_version,
            created_at=datetime.fromisoformat(p.created_at),
            updated_at=datetime.fromisoformat(p.updated_at),
            config_fingerprint=p.config_fingerprint,
        )
    except (ValidationError, ProjectError, ValueError) as exc:
        if isinstance(exc, ServiceSerializationError):
            raise
        raise ServiceSerializationError(f"Invalid CandidateConfig data: {exc}") from exc


def _ser_ar(ar: AssertionResult) -> dict[str, Any]:
    return {
        "assertion_id": ar.assertion_id,
        "claim_ref": ar.claim_ref,
        "evidence": (
            {
                "aborted": ar.evidence.aborted,
                "detail": ar.evidence.detail,
                "error": ar.evidence.error,
                "sequence_id": ar.evidence.sequence_id,
                "status_code": ar.evidence.status_code,
                "step_id": ar.evidence.step_id,
            }
            if ar.evidence is not None
            else None
        ),
        "reason": ar.reason,
        "redacted_placeholder_observed": ar.redacted_placeholder_observed,
        "verdict": ar.verdict.value,
    }


def _ser_inv_res(ir: InvariantVerificationResult) -> dict[str, Any]:
    return {
        "assertion_results": [_ser_ar(a) for a in ir.assertion_results],
        "description": ir.description,
        "evaluability": ir.evaluability.value,
        "evaluation_basis": ir.evaluation_basis,
        "invariant_id": ir.invariant_id,
        "provenance": ir.provenance.value,
        "reason": ir.reason,
        "requirement_id": ir.requirement_id,
        "verdict": ir.verdict.value,
    }


def serialize_verification_report(report: VerificationReport) -> dict[str, Any]:
    """Serialize M4 VerificationReport to a strict versioned JSON-compatible dict."""
    if not isinstance(report, VerificationReport):
        raise ServiceSerializationError("report must be a VerificationReport.")
    return {
        "counts_by_verdict": dict(report.counts_by_verdict),
        "generated_at": report.generated_at.isoformat(),
        "global_invariant_results": [_ser_inv_res(i) for i in report.global_invariant_results],
        "normalized_text_sha256": report.normalized_text_sha256,
        "original_text_sha256": report.original_text_sha256,
        "overall_verdict": report.overall_verdict.value,
        "report_id": report.report_id,
        "requirement_results": [
            {
                "authoritative_claim_count": r.authoritative_claim_count,
                "implementation_status": r.implementation_status.value,
                "invariant_results": [_ser_inv_res(i) for i in r.invariant_results],
                "non_authoritative_claim_count": r.non_authoritative_claim_count,
                "requirement_id": r.requirement_id,
                "setup_assertion_results": [_ser_ar(a) for a in r.setup_assertion_results],
                "spec_status": r.spec_status.value,
                "summary": r.summary,
                "target_assertion_results": [_ser_ar(a) for a in r.target_assertion_results],
                "title": r.title,
                "unmapped_authoritative_claims": list(r.unmapped_authoritative_claims),
                "verdict": r.verdict.value,
                **(
                    {
                        "attested_conditions": [
                            {
                                "claim_ref": att.claim_ref,
                                "claim_text": att.claim_text,
                                "rationale": att.rationale,
                                "request_sha256": att.request_sha256,
                                "requirement_id": att.requirement_id,
                                "reviewer_id": att.reviewer_id,
                            }
                            for att in r.attested_conditions
                        ]
                    }
                    if r.attested_conditions
                    else {}
                ),
            }
            for r in report.requirement_results
        ],
        "run_id": report.run_id,
        "schema_version": DOMAIN_SERIALIZATION_VERSION,
        "spec_id": report.spec_id,
        "trace_sequence_ids": list(report.trace_sequence_ids),
    }


def _de_ar(a: _AssertionResultS) -> AssertionResult:
    return AssertionResult(
        assertion_id=a.assertion_id,
        claim_ref=a.claim_ref,
        verdict=a.verdict,
        reason=a.reason,
        evidence=(
            EvidenceCitation(
                sequence_id=a.evidence.sequence_id,
                step_id=a.evidence.step_id,
                status_code=a.evidence.status_code,
                error=a.evidence.error,
                aborted=a.evidence.aborted,
                detail=a.evidence.detail,
            )
            if a.evidence is not None
            else None
        ),
        redacted_placeholder_observed=a.redacted_placeholder_observed,
    )


def _de_inv_res(i: _InvariantResultS) -> InvariantVerificationResult:
    return InvariantVerificationResult(
        invariant_id=i.invariant_id,
        requirement_id=i.requirement_id,
        description=i.description,
        provenance=i.provenance,
        evaluability=i.evaluability,
        evaluation_basis=i.evaluation_basis,
        verdict=i.verdict,
        assertion_results=tuple(_de_ar(a) for a in i.assertion_results),
        reason=i.reason,
    )


def _de_report_model(p: _VerificationReportS) -> VerificationReport:
    if p.schema_version != DOMAIN_SERIALIZATION_VERSION:
        raise ServiceSerializationError(f"Unsupported report schema_version {p.schema_version!r}.")
    return VerificationReport(
        report_id=p.report_id,
        spec_id=p.spec_id,
        original_text_sha256=p.original_text_sha256,
        normalized_text_sha256=p.normalized_text_sha256,
        run_id=p.run_id,
        requirement_results=tuple(
            RequirementVerificationResult(
                requirement_id=r.requirement_id,
                title=r.title,
                spec_status=r.spec_status,
                verdict=r.verdict,
                implementation_status=r.implementation_status,
                authoritative_claim_count=r.authoritative_claim_count,
                non_authoritative_claim_count=r.non_authoritative_claim_count,
                setup_assertion_results=tuple(_de_ar(a) for a in r.setup_assertion_results),
                target_assertion_results=tuple(_de_ar(a) for a in r.target_assertion_results),
                invariant_results=tuple(_de_inv_res(i) for i in r.invariant_results),
                unmapped_authoritative_claims=tuple(r.unmapped_authoritative_claims),
                summary=r.summary,
                attested_conditions=tuple(
                    AttestedCondition(
                        claim_ref=att.claim_ref,
                        requirement_id=att.requirement_id,
                        reviewer_id=att.reviewer_id,
                        request_sha256=att.request_sha256,
                        claim_text=att.claim_text,
                        rationale=att.rationale,
                    )
                    for att in r.attested_conditions
                ),
            )
            for r in p.requirement_results
        ),
        global_invariant_results=tuple(_de_inv_res(i) for i in p.global_invariant_results),
        overall_verdict=p.overall_verdict,
        counts_by_verdict=p.counts_by_verdict,
        trace_sequence_ids=tuple(p.trace_sequence_ids),
        generated_at=datetime.fromisoformat(p.generated_at),
    )


def deserialize_verification_report(raw: Mapping[str, Any]) -> VerificationReport:
    """Strictly deserialize M4 VerificationReport."""
    if not isinstance(raw, Mapping):
        raise ServiceSerializationError("VerificationReport payload must be a JSON object.")
    try:
        return _de_report_model(_VerificationReportS.model_validate(raw))
    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ServiceSerializationError):
            raise
        raise ServiceSerializationError(f"Invalid VerificationReport data: {exc}") from exc


def serialize_explanation_result(res: ExplanationResult) -> dict[str, Any]:
    """Serialize ExplanationResult to a strict versioned JSON-compatible dict."""
    if not isinstance(res, ExplanationResult):
        raise ServiceSerializationError("res must be an ExplanationResult.")
    exp = res.explanation
    meta = res.metadata
    return {
        "diagnostic_code": res.diagnostic_code,
        "explanation": (
            {
                "evidence_coverage_notes": list(exp.evidence_coverage_notes),
                "limitations": list(exp.limitations),
                "overall_verdict": exp.overall_verdict.value,
                "recommended_investigations": list(exp.recommended_investigations),
                "requirement_explanations": [
                    {
                        "explanation": r.explanation,
                        "missing_evidence_notes": list(r.missing_evidence_notes),
                        "reported_status": r.reported_status.value,
                        "requirement_id": r.requirement_id,
                        "supporting_evidence_refs": list(r.supporting_evidence_refs),
                    }
                    for r in exp.requirement_explanations
                ],
                "summary": exp.summary,
                "workflow_id": exp.workflow_id,
            }
            if exp is not None
            else None
        ),
        "message": res.message,
        "metadata": (
            {
                "generated_at": meta.generated_at.isoformat(),
                "input_truncated": meta.input_truncated,
                "model": meta.model,
                "prompt_version": meta.prompt_version,
                "provider": meta.provider,
                "repair_attempts_used": meta.repair_attempts_used,
                "schema_version": meta.schema_version,
            }
            if meta is not None
            else None
        ),
        "schema_version": DOMAIN_SERIALIZATION_VERSION,
        "succeeded": res.succeeded,
    }


def _de_explanation_model(p: _ExplanationResultS) -> ExplanationResult:
    if p.schema_version != DOMAIN_SERIALIZATION_VERSION:
        raise ServiceSerializationError(
            f"Unsupported explanation schema_version {p.schema_version!r}."
        )
    exp = (
        VerificationExplanation(
            workflow_id=p.explanation.workflow_id,
            overall_verdict=p.explanation.overall_verdict,
            summary=p.explanation.summary,
            requirement_explanations=tuple(
                RequirementExplanation(
                    requirement_id=r.requirement_id,
                    reported_status=r.reported_status,
                    explanation=r.explanation,
                    supporting_evidence_refs=tuple(r.supporting_evidence_refs),
                    missing_evidence_notes=tuple(r.missing_evidence_notes),
                )
                for r in p.explanation.requirement_explanations
            ),
            limitations=tuple(p.explanation.limitations),
            recommended_investigations=tuple(p.explanation.recommended_investigations),
            evidence_coverage_notes=tuple(p.explanation.evidence_coverage_notes),
        )
        if p.explanation is not None
        else None
    )
    meta = (
        ExplanationMetadata(
            prompt_version=p.metadata.prompt_version,
            schema_version=p.metadata.schema_version,
            provider=p.metadata.provider,
            model=p.metadata.model,
            repair_attempts_used=p.metadata.repair_attempts_used,
            input_truncated=p.metadata.input_truncated,
            generated_at=datetime.fromisoformat(p.metadata.generated_at),
        )
        if p.metadata is not None
        else None
    )
    return ExplanationResult(
        succeeded=p.succeeded,
        explanation=exp,
        metadata=meta,
        diagnostic_code=p.diagnostic_code,
        message=p.message,
    )


def deserialize_explanation_result(raw: Mapping[str, Any]) -> ExplanationResult:
    """Strictly deserialize ExplanationResult."""
    if not isinstance(raw, Mapping):
        raise ServiceSerializationError("ExplanationResult payload must be a JSON object.")
    try:
        return _de_explanation_model(_ExplanationResultS.model_validate(raw))
    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ServiceSerializationError):
            raise
        raise ServiceSerializationError(f"Invalid ExplanationResult data: {exc}") from exc


def serialize_run_record(rec: RunRecord) -> dict[str, Any]:
    """Serialize RunRecord to a strict versioned JSON-compatible dict."""
    if not isinstance(rec, RunRecord):
        raise ServiceSerializationError("rec must be a RunRecord.")
    out: dict[str, Any] = {
        "approval_fingerprint": rec.approval_fingerprint,
        "candidate_id": rec.candidate_id,
        "candidate_version": rec.candidate_version,
        "diagnostics": [
            {
                "code": d.code,
                "message": d.message,
                "module": d.module,
                "requirement_id": d.requirement_id,
                "scenario_id": d.scenario_id,
                "severity": d.severity.value,
                "target_id": d.target_id,
            }
            for d in rec.diagnostics
        ],
        "explanation_requested": rec.explanation_requested,
        "explanation_result": (
            serialize_explanation_result(rec.explanation_result)
            if rec.explanation_result is not None
            else None
        ),
        "model_approval_verified": rec.model_approval_verified,
        "project_id": rec.project_id,
        "provider_health_summaries": [
            {
                "diagnostic_code": h.diagnostic_code,
                "health_check_supported": h.health_check_supported,
                "model_available": h.model_available,
                "operation": h.operation,
                "provider_type": h.provider_type,
                "requested_model": h.requested_model,
                "server_reachable": h.server_reachable,
                "status": h.status.value,
            }
            for h in rec.provider_health_summaries
        ],
        "recorded_at": rec.recorded_at.isoformat(),
        "schema_version": rec.schema_version,
        "spec_hashes": list(rec.spec_hashes) if rec.spec_hashes is not None else None,
        "spec_id": rec.spec_id,
        "stage_summaries": [
            {
                "issue_codes": list(s.issue_codes),
                "message": s.message,
                "stage": s.stage,
                "status": s.status.value,
            }
            for s in rec.stage_summaries
        ],
        "status": rec.status.value,
        "verification_report": (
            serialize_verification_report(rec.verification_report)
            if rec.verification_report is not None
            else None
        ),
        "workflow_id": rec.workflow_id,
    }
    if rec.candidate_config_name is not None:
        out["candidate_config_name"] = rec.candidate_config_name
    if rec.candidate_config_fingerprint is not None:
        out["candidate_config_fingerprint"] = rec.candidate_config_fingerprint
    if rec.assertion_meta_ref is not None:
        from featureguard.coverage.assertion_meta import validate_assertion_meta_ref

        out["assertion_meta_ref"] = validate_assertion_meta_ref(rec.assertion_meta_ref)
    if rec.assertion_meta_sha256 is not None:
        out["assertion_meta_sha256"] = rec.assertion_meta_sha256
    return out


def deserialize_run_record(raw: Mapping[str, Any]) -> RunRecord:
    """Strictly deserialize RunRecord from a JSON dict."""
    if not isinstance(raw, Mapping):
        raise ServiceSerializationError("RunRecord payload must be a JSON object.")
    try:
        p = _RunRecordS.model_validate(raw)
        if p.schema_version != DOMAIN_SERIALIZATION_VERSION:
            raise ServiceSerializationError(
                f"Unsupported run record schema_version {p.schema_version!r}."
            )
        hashes: tuple[str, str] | None = None
        if p.spec_hashes is not None:
            if len(p.spec_hashes) != 2:
                raise ServiceSerializationError("spec_hashes must have 2 entries.")
            hashes = (p.spec_hashes[0], p.spec_hashes[1])
        return RunRecord(
            workflow_id=p.workflow_id,
            project_id=p.project_id,
            status=p.status,
            spec_id=p.spec_id,
            spec_hashes=hashes,
            candidate_id=p.candidate_id,
            candidate_version=p.candidate_version,
            approval_fingerprint=p.approval_fingerprint,
            model_approval_verified=p.model_approval_verified,
            provider_health_summaries=tuple(
                ProviderHealthSummary(
                    operation=h.operation,
                    provider_type=h.provider_type,
                    requested_model=h.requested_model,
                    health_check_supported=h.health_check_supported,
                    status=h.status,
                    server_reachable=h.server_reachable,
                    model_available=h.model_available,
                    diagnostic_code=h.diagnostic_code,
                )
                for h in p.provider_health_summaries
            ),
            stage_summaries=tuple(
                StageSummary(s.stage, s.status, s.message, tuple(s.issue_codes))
                for s in p.stage_summaries
            ),
            verification_report=(
                _de_report_model(p.verification_report)
                if p.verification_report is not None
                else None
            ),
            explanation_requested=p.explanation_requested,
            explanation_result=(
                _de_explanation_model(p.explanation_result)
                if p.explanation_result is not None
                else None
            ),
            diagnostics=tuple(
                OrchestrationDiagnostic(
                    d.code,
                    d.severity,
                    d.module,
                    d.target_id,
                    d.requirement_id,
                    d.scenario_id,
                    d.message,
                )
                for d in p.diagnostics
            ),
            recorded_at=datetime.fromisoformat(p.recorded_at),
            schema_version=p.schema_version,
            candidate_config_name=p.candidate_config_name,
            candidate_config_fingerprint=p.candidate_config_fingerprint,
            assertion_meta_ref=(
                __import__(
                    "featureguard.coverage.assertion_meta",
                    fromlist=["validate_assertion_meta_ref"],
                ).validate_assertion_meta_ref(p.assertion_meta_ref)
                if p.assertion_meta_ref is not None
                else None
            ),
            assertion_meta_sha256=p.assertion_meta_sha256,
        )
    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ServiceSerializationError):
            raise
        raise ServiceSerializationError(f"Invalid RunRecord data: {exc}") from exc


class _CodeLocationS(_Strict):
    relative_path: StrictStr
    file_sha256: StrictStr
    line_start: StrictInt
    line_end: StrictInt
    char_col_start: StrictInt
    char_col_end: StrictInt
    utf8_col_start: StrictInt
    utf8_col_end: StrictInt
    excerpt: StrictStr


class _FileRecordS(_Strict):
    relative_path: StrictStr
    file_sha256: StrictStr
    size_bytes: StrictInt
    line_count: StrictInt


class _SymbolEvidenceS(_Strict):
    symbol_id: StrictStr
    module_name: StrictStr
    name: StrictStr
    qualified_name: StrictStr
    kind: SymbolKind
    signature: StrictStr
    location: _CodeLocationS
    decorators: list[StrictStr] = Field(default_factory=list)
    origin: EvidenceOrigin = EvidenceOrigin.OBSERVED_FACT


class _SchemaFieldS(_Strict):
    name: StrictStr
    type_annotation: StrictStr
    requiredness: FieldRequiredness
    default_present: StrictBool = False
    has_default_factory: StrictBool = False


class _SchemaEvidenceS(_Strict):
    schema_id: StrictStr
    name: StrictStr
    base_classes: list[StrictStr] = Field(default_factory=list)
    fields: list[_SchemaFieldS] = Field(default_factory=list)
    location: _CodeLocationS
    origin: EvidenceOrigin = EvidenceOrigin.OBSERVED_FACT


class _RouteEvidenceS(_Strict):
    route_id: StrictStr
    framework: FrameworkKind
    http_method: StrictStr
    path: StrictStr
    handler_qualified_name: StrictStr
    location: _CodeLocationS
    request_schema_names: list[StrictStr] = Field(default_factory=list)
    response_schema_name: StrictStr | None = None
    status_code_hint: StrictInt | None = None
    origin: EvidenceOrigin = EvidenceOrigin.OBSERVED_FACT


class _DependencyEdgeS(_Strict):
    source_module: StrictStr
    target_module: StrictStr
    imported_names: list[StrictStr] = Field(default_factory=list)
    is_internal: StrictBool
    location: _CodeLocationS
    kind: CodeDependencyKind = CodeDependencyKind.IMPORT
    origin: EvidenceOrigin = EvidenceOrigin.OBSERVED_FACT


class _ScanIssueS(_Strict):
    relative_path: StrictStr
    code: StrictStr
    severity: ScanIssueSeverity
    message: StrictStr


class _CodeEvidenceS(_Strict):
    root_label: StrictStr
    files: list[_FileRecordS] = Field(default_factory=list)
    symbols: list[_SymbolEvidenceS] = Field(default_factory=list)
    schemas: list[_SchemaEvidenceS] = Field(default_factory=list)
    routes: list[_RouteEvidenceS] = Field(default_factory=list)
    dependencies: list[_DependencyEdgeS] = Field(default_factory=list)
    issues: list[_ScanIssueS] = Field(default_factory=list)
    truncated: StrictBool = False
    snapshot_consistent: StrictBool = True


class _TraceabilityLinkS(_Strict):
    requirement_id: StrictStr
    target_kind: StrictStr
    target_id: StrictStr
    match_strength: MatchStrength
    match_reasons: list[StrictStr]
    origin: EvidenceOrigin = EvidenceOrigin.INFERRED_RELATIONSHIP


class _CodeAnalysisEnvelopeS(_Strict):
    schema_version: StrictStr = DOMAIN_SERIALIZATION_VERSION
    advisory: StrictBool = True
    analysis_id: StrictStr
    source_root_label: StrictStr
    analyzed_at: StrictStr
    spec_name: StrictStr | None = None
    spec_id: StrictStr | None = None
    unmapped_requirement_ids: list[StrictStr] = Field(default_factory=list)
    saved_artifact_name: StrictStr | None = None
    evidence: _CodeEvidenceS
    traceability_links: list[_TraceabilityLinkS] = Field(default_factory=list)


def _ser_loc(loc: CodeLocation) -> dict[str, Any]:
    return {
        "char_col_end": loc.char_col_end,
        "char_col_start": loc.char_col_start,
        "excerpt": loc.excerpt,
        "file_sha256": loc.file_sha256,
        "line_end": loc.line_end,
        "line_start": loc.line_start,
        "relative_path": loc.relative_path,
        "utf8_col_end": loc.utf8_col_end,
        "utf8_col_start": loc.utf8_col_start,
    }


def _de_loc(loc: _CodeLocationS) -> CodeLocation:
    return CodeLocation(
        relative_path=loc.relative_path,
        file_sha256=loc.file_sha256,
        line_start=loc.line_start,
        line_end=loc.line_end,
        char_col_start=loc.char_col_start,
        char_col_end=loc.char_col_end,
        utf8_col_start=loc.utf8_col_start,
        utf8_col_end=loc.utf8_col_end,
        excerpt=loc.excerpt,
    )


def serialize_code_analysis(service_result: CodeIntelServiceResult) -> dict[str, Any]:
    """Serialize a CodeIntelServiceResult into a versioned advisory JSON payload."""
    if not isinstance(service_result, CodeIntelServiceResult):
        raise ServiceSerializationError("Expected a CodeIntelServiceResult instance.")
    ev = service_result.result.evidence
    return {
        "advisory": True,
        "analysis_id": service_result.analysis_id,
        "analyzed_at": service_result.analyzed_at.isoformat(),
        "evidence": {
            "dependencies": [
                {
                    "imported_names": list(d.imported_names),
                    "is_internal": d.is_internal,
                    "kind": d.kind.value,
                    "location": _ser_loc(d.location),
                    "origin": d.origin.value,
                    "source_module": d.source_module,
                    "target_module": d.target_module,
                }
                for d in ev.dependencies
            ],
            "files": [
                {
                    "file_sha256": f.file_sha256,
                    "line_count": f.line_count,
                    "relative_path": f.relative_path,
                    "size_bytes": f.size_bytes,
                }
                for f in ev.files
            ],
            "issues": [
                {
                    "code": i.code,
                    "message": i.message,
                    "relative_path": i.relative_path,
                    "severity": i.severity.value,
                }
                for i in ev.issues
            ],
            "root_label": ev.root_label,
            "routes": [
                {
                    "framework": r.framework.value,
                    "handler_qualified_name": r.handler_qualified_name,
                    "http_method": r.http_method,
                    "location": _ser_loc(r.location),
                    "origin": r.origin.value,
                    "path": r.path,
                    "request_schema_names": list(r.request_schema_names),
                    "response_schema_name": r.response_schema_name,
                    "route_id": r.route_id,
                    "status_code_hint": r.status_code_hint,
                }
                for r in ev.routes
            ],
            "schemas": [
                {
                    "base_classes": list(s.base_classes),
                    "fields": [
                        {
                            "default_present": fld.default_present,
                            "has_default_factory": fld.has_default_factory,
                            "name": fld.name,
                            "requiredness": fld.requiredness.value,
                            "type_annotation": fld.type_annotation,
                        }
                        for fld in s.fields
                    ],
                    "location": _ser_loc(s.location),
                    "name": s.name,
                    "origin": s.origin.value,
                    "schema_id": s.schema_id,
                }
                for s in ev.schemas
            ],
            "snapshot_consistent": ev.snapshot_consistent,
            "symbols": [
                {
                    "decorators": list(sym.decorators),
                    "kind": sym.kind.value,
                    "location": _ser_loc(sym.location),
                    "module_name": sym.module_name,
                    "name": sym.name,
                    "origin": sym.origin.value,
                    "qualified_name": sym.qualified_name,
                    "signature": sym.signature,
                    "symbol_id": sym.symbol_id,
                }
                for sym in ev.symbols
            ],
            "truncated": ev.truncated,
        },
        "saved_artifact_name": service_result.saved_artifact_name,
        "schema_version": service_result.schema_version,
        "source_root_label": service_result.source_root_label,
        "spec_id": service_result.spec_id,
        "spec_name": service_result.spec_name,
        "traceability_links": [
            {
                "match_reasons": list(link.match_reasons),
                "match_strength": link.match_strength.value,
                "origin": link.origin.value,
                "requirement_id": link.requirement_id,
                "target_id": link.target_id,
                "target_kind": link.target_kind,
            }
            for link in service_result.result.traceability_links
        ],
        "unmapped_requirement_ids": list(service_result.unmapped_requirement_ids),
    }


def deserialize_code_analysis(data: Mapping[str, Any]) -> CodeIntelServiceResult:
    """Strictly validate and deserialize a persisted CodeIntelServiceResult."""
    if not isinstance(data, Mapping):
        raise ServiceSerializationError("Code analysis payload must be a JSON object.")
    try:
        p = _CodeAnalysisEnvelopeS.model_validate(dict(data))
        if p.schema_version != DOMAIN_SERIALIZATION_VERSION:
            raise ServiceSerializationError(
                f"Incompatible code analysis schema_version {p.schema_version!r}; "
                f"expected {DOMAIN_SERIALIZATION_VERSION!r}."
            )
        if p.advisory is not True:
            raise ServiceSerializationError(
                "Persisted code analysis must remain strictly advisory (advisory=true)."
            )
        ev = CodeEvidence(
            root_label=p.evidence.root_label,
            files=tuple(
                FileRecord(
                    relative_path=f.relative_path,
                    file_sha256=f.file_sha256,
                    size_bytes=f.size_bytes,
                    line_count=f.line_count,
                )
                for f in p.evidence.files
            ),
            symbols=tuple(
                SymbolEvidence(
                    symbol_id=s.symbol_id,
                    module_name=s.module_name,
                    name=s.name,
                    qualified_name=s.qualified_name,
                    kind=s.kind,
                    signature=s.signature,
                    location=_de_loc(s.location),
                    decorators=tuple(s.decorators),
                    origin=s.origin,
                )
                for s in p.evidence.symbols
            ),
            schemas=tuple(
                SchemaEvidence(
                    schema_id=s.schema_id,
                    name=s.name,
                    base_classes=tuple(s.base_classes),
                    fields=tuple(
                        SchemaField(
                            name=fld.name,
                            type_annotation=fld.type_annotation,
                            requiredness=fld.requiredness,
                            default_present=fld.default_present,
                            has_default_factory=fld.has_default_factory,
                        )
                        for fld in s.fields
                    ),
                    location=_de_loc(s.location),
                    origin=s.origin,
                )
                for s in p.evidence.schemas
            ),
            routes=tuple(
                RouteEvidence(
                    route_id=r.route_id,
                    framework=r.framework,
                    http_method=r.http_method,
                    path=r.path,
                    handler_qualified_name=r.handler_qualified_name,
                    location=_de_loc(r.location),
                    request_schema_names=tuple(r.request_schema_names),
                    response_schema_name=r.response_schema_name,
                    status_code_hint=r.status_code_hint,
                    origin=r.origin,
                )
                for r in p.evidence.routes
            ),
            dependencies=tuple(
                DependencyEdge(
                    source_module=d.source_module,
                    target_module=d.target_module,
                    imported_names=tuple(d.imported_names),
                    is_internal=d.is_internal,
                    location=_de_loc(d.location),
                    kind=d.kind,
                    origin=d.origin,
                )
                for d in p.evidence.dependencies
            ),
            issues=tuple(
                ScanIssue(
                    relative_path=i.relative_path,
                    code=i.code,
                    severity=i.severity,
                    message=i.message,
                )
                for i in p.evidence.issues
            ),
            truncated=p.evidence.truncated,
            snapshot_consistent=p.evidence.snapshot_consistent,
        )
        links = tuple(
            TraceabilityLink(
                requirement_id=link.requirement_id,
                target_kind=link.target_kind,
                target_id=link.target_id,
                match_strength=link.match_strength,
                match_reasons=tuple(link.match_reasons),
                origin=link.origin,
            )
            for link in p.traceability_links
        )
        analysis = CodeAnalysisResult(evidence=ev, traceability_links=links)
        return CodeIntelServiceResult(
            analysis_id=p.analysis_id,
            source_root_label=p.source_root_label,
            analyzed_at=datetime.fromisoformat(p.analyzed_at),
            result=analysis,
            spec_name=p.spec_name,
            spec_id=p.spec_id,
            unmapped_requirement_ids=tuple(p.unmapped_requirement_ids),
            saved_artifact_name=p.saved_artifact_name,
            from_cache=True,
            schema_version=p.schema_version,
        )
    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ServiceSerializationError):
            raise
        raise ServiceSerializationError(f"Invalid code analysis data: {exc}") from exc
