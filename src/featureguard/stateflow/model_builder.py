"""Deterministic M3 ExpectedBehaviourSpec -> M6 StateModel builder (M6.4).

Converts only structured M3 metadata and provenance without natural-language
parsing, LLM calls, or candidate code inspection.

Actor-to-entity boundary:
- M3 ``AtomicRequirement.actor`` denotes an action initiator/role, not
  necessarily a tracked domain entity. This builder preserves actor metadata
  on ``StateTransition`` (``actor_claim``, ``actor_label``) and never fabricates
  ``StateEntity`` objects from actor names or requirement IDs.
"""

from dataclasses import dataclass

from featureguard.requirements.models import (
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    Invariant,
    ProvenanceKind,
    RequirementStatus,
)
from featureguard.stateflow.config import StateFlowLimits
from featureguard.stateflow.models import (
    ClaimSourceRef,
    StateInvariant,
    StateModel,
    StateTransition,
)
from featureguard.stateflow.validator import (
    StateModelValidationResult,
    ValidationIssueSeverity,
    validate_state_model,
)


_AUTHORITATIVE_PROVENANCES = frozenset({ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED})


@dataclass(frozen=True)
class StateModelBuildIssue:
    """Structured issue emitted during deterministic M3 -> StateModel conversion."""

    code: str
    severity: ValidationIssueSeverity
    requirement_id: str | None
    claim_ref: str | None
    provenance: ProvenanceKind | None
    message: str


@dataclass(frozen=True)
class StateModelBuildResult:
    """Result of deterministic StateModel construction and validation."""

    model: StateModel | None
    validation: StateModelValidationResult | None
    build_issues: tuple[StateModelBuildIssue, ...] = ()
    source_claims: tuple[ClaimSourceRef, ...] = ()
    is_structurally_valid: bool = False
    is_fully_authoritative: bool = False
    has_unresolved_elements: bool = False


def _record_invariant(
    inv: Invariant,
    req_id: str | None,
    claim_ref: str,
    build_issues: list[StateModelBuildIssue],
    source_claims: list[ClaimSourceRef],
    unresolved_gaps: list[str],
) -> StateInvariant:
    ref = ClaimSourceRef(
        requirement_id=req_id or "GLOBAL",
        claim_ref=claim_ref,
        provenance=inv.provenance,
    )
    source_claims.append(ref)

    if inv.provenance not in _AUTHORITATIVE_PROVENANCES:
        sev = (
            ValidationIssueSeverity.WARNING
            if inv.provenance is ProvenanceKind.CONFLICTING
            else ValidationIssueSeverity.INFO
        )
        build_issues.append(
            StateModelBuildIssue(
                code="NON_AUTHORITATIVE_CLAIM",
                severity=sev,
                requirement_id=req_id,
                claim_ref=claim_ref,
                provenance=inv.provenance,
                message=f"Invariant {inv.invariant_id!r} has non-authoritative provenance ({inv.provenance.value}).",
            )
        )
        unresolved_gaps.append(
            f"{inv.invariant_id}: non-authoritative provenance ({inv.provenance.value})"
        )

    if inv.evaluability is EvaluabilityKind.STRUCTURED_CANDIDATE:
        build_issues.append(
            StateModelBuildIssue(
                code="UNSUPPORTED_STRUCTURED_CONDITION",
                severity=ValidationIssueSeverity.INFO,
                requirement_id=req_id,
                claim_ref=claim_ref,
                provenance=inv.provenance,
                message=(
                    f"Invariant {inv.invariant_id!r} structured_condition is preserved as "
                    "non-executable prose (condition=None)."
                ),
            )
        )
        unresolved_gaps.append(f"{inv.invariant_id}: unparsed structured_condition")
    elif inv.evaluability in {
        EvaluabilityKind.HUMAN_READABLE_ONLY,
        EvaluabilityKind.NOT_EVALUABLE_YET,
    }:
        build_issues.append(
            StateModelBuildIssue(
                code="UNSUPPORTED_PROSE_INVARIANT",
                severity=ValidationIssueSeverity.INFO,
                requirement_id=req_id,
                claim_ref=claim_ref,
                provenance=inv.provenance,
                message=f"Invariant {inv.invariant_id!r} is {inv.evaluability.value}.",
            )
        )

    return StateInvariant(
        invariant_id=inv.invariant_id,
        description=inv.description,
        source_claim=ref,
        condition=None,
    )


def build_state_model(
    spec: ExpectedBehaviourSpec,
    limits: StateFlowLimits | None = None,
) -> StateModelBuildResult:
    """Deterministically build and validate a StateModel from an M3 ExpectedBehaviourSpec."""
    active_limits = limits if limits is not None else StateFlowLimits()
    if not isinstance(active_limits, StateFlowLimits):
        raise ValueError("limits must be a StateFlowLimits instance.")
    if not isinstance(spec, ExpectedBehaviourSpec):
        raise ValueError("spec must be an ExpectedBehaviourSpec instance.")

    build_issues: list[StateModelBuildIssue] = []
    source_claims: list[ClaimSourceRef] = []
    unresolved_gaps: list[str] = []

    if not spec.requirements and not spec.global_invariants:
        build_issues.append(
            StateModelBuildIssue(
                code="EMPTY_SPECIFICATION",
                severity=ValidationIssueSeverity.INFO,
                requirement_id=None,
                claim_ref=None,
                provenance=None,
                message="ExpectedBehaviourSpec contains no requirements or global invariants.",
            )
        )

    if len(spec.requirements) > active_limits.max_transitions:
        build_issues.append(
            StateModelBuildIssue(
                code="BUILD_LIMIT_EXCEEDED",
                severity=ValidationIssueSeverity.ERROR,
                requirement_id=None,
                claim_ref=None,
                provenance=None,
                message=(
                    f"Requirement count ({len(spec.requirements)}) exceeds "
                    f"max_transitions ({active_limits.max_transitions})."
                ),
            )
        )
        return StateModelBuildResult(
            model=None,
            validation=None,
            build_issues=tuple(build_issues),
            source_claims=(),
            is_structurally_valid=False,
            is_fully_authoritative=False,
            has_unresolved_elements=True,
        )

    transitions: list[StateTransition] = []
    invariants: list[StateInvariant] = []

    for req in spec.requirements:
        actor_claim: ClaimSourceRef | None = None
        actor_label: str | None = None
        if req.actor is not None:
            actor_claim = ClaimSourceRef(
                req.requirement_id,
                "actor",
                req.actor.provenance,
                clarification_id=req.actor.clarification_id,
            )
            actor_label = req.actor.text.strip()
            source_claims.append(actor_claim)

        action_claim = ClaimSourceRef(
            req.requirement_id,
            "action",
            req.action.provenance,
            clarification_id=req.action.clarification_id,
        )
        source_claims.append(action_claim)
        tr_unspecified: list[str] = [
            "Target domain entity is unresolved (M3 actor is a role/initiator, not a domain entity)."
        ]
        build_issues.append(
            StateModelBuildIssue(
                code="UNRESOLVED_TARGET_ENTITY",
                severity=ValidationIssueSeverity.INFO,
                requirement_id=req.requirement_id,
                claim_ref="actor" if req.actor is not None else "action",
                provenance=(req.actor.provenance if req.actor is not None else req.action.provenance),
                message=(
                    f"Requirement {req.requirement_id} has no structured target StateEntity; "
                    "actor roles and requirement IDs are not promoted to entities."
                ),
            )
        )
        unresolved_gaps.append(f"{req.requirement_id}: target domain entity unresolved")

        if req.status is RequirementStatus.CONFLICTING:
            build_issues.append(
                StateModelBuildIssue(
                    code="CONFLICTING_REQUIREMENT",
                    severity=ValidationIssueSeverity.WARNING,
                    requirement_id=req.requirement_id,
                    claim_ref=None,
                    provenance=ProvenanceKind.CONFLICTING,
                    message=f"Requirement {req.requirement_id} has status CONFLICTING.",
                )
            )
            unresolved_gaps.append(f"{req.requirement_id}: status CONFLICTING")
            tr_unspecified.append("Requirement status is CONFLICTING.")

        if req.status is RequirementStatus.NEEDS_CLARIFICATION or req.ambiguities:
            build_issues.append(
                StateModelBuildIssue(
                    code="UNRESOLVED_AMBIGUITY",
                    severity=ValidationIssueSeverity.WARNING,
                    requirement_id=req.requirement_id,
                    claim_ref=None,
                    provenance=None,
                    message=(
                        f"Requirement {req.requirement_id} needs clarification "
                        f"({len(req.ambiguities)} open ambiguity flag(s))."
                    ),
                )
            )
            unresolved_gaps.append(f"{req.requirement_id}: needs clarification")
            for amb in req.ambiguities:
                tr_unspecified.append(f"{amb.code}: {amb.message}")

        if req.action.provenance not in _AUTHORITATIVE_PROVENANCES:
            build_issues.append(
                StateModelBuildIssue(
                    code="NON_AUTHORITATIVE_CLAIM",
                    severity=ValidationIssueSeverity.INFO,
                    requirement_id=req.requirement_id,
                    claim_ref="action",
                    provenance=req.action.provenance,
                    message=f"{req.requirement_id}.action is {req.action.provenance.value}.",
                )
            )
            unresolved_gaps.append(
                f"{req.requirement_id}.action: non-authoritative ({req.action.provenance.value})"
            )

        for field_name, collection in (
            ("preconditions", req.preconditions),
            ("expected_outcomes", req.expected_outcomes),
            ("constraints", req.constraints),
        ):
            for idx, claim in enumerate(collection):
                c_ref = f"{field_name}[{idx}]"
                ref = ClaimSourceRef(
                    req.requirement_id,
                    c_ref,
                    claim.provenance,
                    clarification_id=claim.clarification_id,
                )
                source_claims.append(ref)
                build_issues.append(
                    StateModelBuildIssue(
                        code="UNSUPPORTED_FREE_FORM_CLAIM",
                        severity=ValidationIssueSeverity.INFO,
                        requirement_id=req.requirement_id,
                        claim_ref=c_ref,
                        provenance=claim.provenance,
                        message=(
                            f"Free-form claim {req.requirement_id}.{c_ref} ({claim.provenance.value}) "
                            "is not parsed into typed conditions/mutations without explicit grammar."
                        ),
                    )
                )
                tr_unspecified.append(f"Unparsed {c_ref} ({claim.provenance.value})")
                unresolved_gaps.append(f"{req.requirement_id}.{c_ref}: free-form prose")

        for idx, inv in enumerate(req.invariants):
            invariants.append(
                _record_invariant(
                    inv,
                    req.requirement_id,
                    f"invariants[{idx}]",
                    build_issues,
                    source_claims,
                    unresolved_gaps,
                )
            )

        transitions.append(
            StateTransition(
                transition_id=f"T-{req.requirement_id}",
                name=req.title,
                entity_name=None,
                action_claim=action_claim,
                actor_claim=actor_claim,
                actor_label=actor_label,
                unspecified_details=tuple(tr_unspecified),
            )
        )

    for idx, ginv in enumerate(spec.global_invariants):
        invariants.append(
            _record_invariant(
                ginv,
                None,
                f"global_invariants[{idx}]",
                build_issues,
                source_claims,
                unresolved_gaps,
            )
        )

    model = StateModel(
        model_id=f"SM-{spec.spec_id}",
        spec_id=spec.spec_id,
        entities=(),
        variables=(),
        transitions=tuple(transitions),
        invariants=tuple(invariants),
        dependencies=(),
        unresolved_gaps=tuple(unresolved_gaps),
    )
    validation = validate_state_model(model, spec=spec, limits=active_limits)
    has_unresolved = bool(unresolved_gaps) or not validation.is_fully_authoritative

    return StateModelBuildResult(
        model=model,
        validation=validation,
        build_issues=tuple(build_issues),
        source_claims=tuple(source_claims),
        is_structurally_valid=validation.is_valid,
        is_fully_authoritative=validation.is_fully_authoritative and not unresolved_gaps,
        has_unresolved_elements=has_unresolved,
    )
