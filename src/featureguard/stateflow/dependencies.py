"""Deterministic typed dependency graph and invariant interaction builder (M6.5).

Separates static variable overlap (STRUCTURAL_VARIABLE_LINK), simulation-proven
enabling (PROVEN_ENABLING), unresolved uncertainty (UNRESOLVED_RELATIONSHIP), and
symmetric invariant-coupled interactions (InvariantInteractionPair).
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from featureguard.requirements.models import ExpectedBehaviourSpec, ProvenanceKind
from featureguard.stateflow.config import StateFlowLimits
from featureguard.stateflow.models import (
    ClaimSourceRef,
    DependencyKind,
    DependencyStrength,
    EntityLifecycleOp,
    FeatureDependency,
    InitialStateSetup,
    InvariantInteractionPair,
    StateCondition,
    StateModel,
    StateTransition,
    StateVarType,
    TriBool,
    TypedDependencyEdge,
)
from featureguard.stateflow.simulator import (
    SimulationResult,
    TransitionOutcomeKind,
    UnknownValueType,
    create_initial_state,
    evaluate_condition,
    simulate_transition,
)
from featureguard.stateflow.validator import (
    StateValidationIssue,
    ValidationIssueSeverity,
    validate_invariant_interaction_pair,
    validate_state_model,
)


_AUTHORITATIVE_PROVENANCES = frozenset({ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED})


@dataclass(frozen=True)
class DependencyGraphResult:
    """Immutable dependency graph and symmetric invariant interaction output."""

    edges: tuple[TypedDependencyEdge, ...] = ()
    invariant_pairs: tuple[InvariantInteractionPair, ...] = ()
    adjacency: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    issues: tuple[StateValidationIssue, ...] = ()
    is_valid: bool = True
    truncated: bool = False

    def __post_init__(self) -> None:
        frozen_adj = {k: tuple(v) for k, v in self.adjacency.items()}
        object.__setattr__(self, "adjacency", MappingProxyType(frozen_adj))


def _writer_claims_for_var(
    transition: StateTransition,
    var_id: str,
) -> tuple[list[ClaimSourceRef], bool]:
    """Return (supporting_claims, is_id_create_or_set) for writes to ``var_id``."""
    claims: list[ClaimSourceRef] = []
    is_id_write = False
    for mut in transition.mutations:
        if mut.var_id == var_id:
            claims.append(mut.source_claim)
            is_id_write = True
    le = transition.lifecycle_effect
    if (
        le is not None
        and le.operation is EntityLifecycleOp.CREATE
        and le.id_var_id == var_id
    ):
        claims.append(le.source_claim)
        is_id_write = True
    return claims, is_id_write


def _classify_edge_strength(
    prod: StateTransition,
    cons: StateTransition,
    shared_var_id: str,
    writer_claims: list[ClaimSourceRef],
    cons_conds: list[StateCondition],
    prod_res: SimulationResult,
    model: StateModel,
    initial_state,  # AbstractState
    spec: ExpectedBehaviourSpec | None,
) -> tuple[DependencyStrength, StateValidationIssue | None]:
    var_def = next(v for v in model.variables if v.var_id == shared_var_id)
    before_evals = [evaluate_condition(c, initial_state, var_def) for c in cons_conds]
    after_evals = [
        evaluate_condition(c, prod_res.resulting_state, var_def) for c in cons_conds
    ]

    before_val = initial_state.get_var(shared_var_id)
    after_val = prod_res.resulting_state.get_var(shared_var_id)
    mut_applied = any(m.var_id == shared_var_id for m in prod_res.applied_mutations) or (
        prod_res.applied_lifecycle is not None
        and prod_res.applied_lifecycle.id_var_id == shared_var_id
    )
    value_changed_or_initialized = mut_applied and (
        not isinstance(after_val, UnknownValueType)
        and (isinstance(before_val, UnknownValueType) or after_val != before_val or after_val is not None)
    )

    writer_auth = all(c.provenance in _AUTHORITATIVE_PROVENANCES for c in writer_claims)
    cond_auth = all(c.source_claim.provenance in _AUTHORITATIVE_PROVENANCES for c in cons_conds)

    is_proven_enabling = (
        spec is not None
        and prod_res.outcome is TransitionOutcomeKind.APPLIED
        and prod_res.precondition_eval is TriBool.TRUE
        and writer_auth
        and cond_auth
        and value_changed_or_initialized
        and any(ev in {TriBool.FALSE, TriBool.UNKNOWN} for ev in before_evals)
        and all(ev is TriBool.TRUE for ev in after_evals)
    )
    if is_proven_enabling:
        return DependencyStrength.PROVEN_ENABLING, None

    if prod_res.outcome is TransitionOutcomeKind.REJECTED_PRECONDITION_FALSE:
        return DependencyStrength.STRUCTURAL_VARIABLE_LINK, None

    if (
        prod_res.outcome is TransitionOutcomeKind.BLOCKED_PRECONDITION_UNKNOWN
        or any(ev is TriBool.UNKNOWN for ev in after_evals)
        or (prod_res.outcome is TransitionOutcomeKind.APPLIED and not mut_applied)
    ):
        issue = StateValidationIssue(
            "UNRESOLVED_DEPENDENCY_RELATIONSHIP",
            ValidationIssueSeverity.INFO,
            "dependency",
            f"DEP-{prod.transition_id}-{cons.transition_id}-{shared_var_id}",
            f"Relationship {prod.transition_id!r} -> {cons.transition_id!r} on {shared_var_id!r} "
            "cannot be conclusively evaluated due to unknown state.",
        )
        return DependencyStrength.UNRESOLVED_RELATIONSHIP, issue

    return DependencyStrength.STRUCTURAL_VARIABLE_LINK, None


def build_dependency_graph(
    model: StateModel,
    *,
    spec: ExpectedBehaviourSpec | None = None,
    initial_setup: InitialStateSetup | None = None,
    limits: StateFlowLimits | None = None,
) -> DependencyGraphResult:
    """Build deterministic typed dependency edges and symmetric invariant pairs."""
    if not isinstance(model, StateModel):
        raise ValueError("model must be a StateModel instance.")
    active_limits = limits if limits is not None else StateFlowLimits()
    if not isinstance(active_limits, StateFlowLimits):
        raise ValueError("limits must be a StateFlowLimits instance.")

    validation = validate_state_model(model, spec=spec, limits=active_limits)
    issues: list[StateValidationIssue] = list(validation.issues)
    if not validation.is_valid:
        return DependencyGraphResult(
            issues=tuple(issues),
            is_valid=False,
        )

    initial_state = create_initial_state(model, initial_setup)
    sorted_transitions = sorted(model.transitions, key=lambda t: t.transition_id)
    var_by_id = {v.var_id: v for v in model.variables}

    sim_cache: dict[str, SimulationResult] = {
        tr.transition_id: simulate_transition(model, initial_state, tr.transition_id)
        for tr in sorted_transitions
    }

    edges: list[TypedDependencyEdge] = []
    truncated = False

    for prod in sorted_transitions:
        if truncated:
            break
        for cons in sorted_transitions:
            if prod.transition_id == cons.transition_id:
                continue
            conds_by_var: dict[str, list[StateCondition]] = {}
            for cond in cons.preconditions:
                conds_by_var.setdefault(cond.var_id, []).append(cond)

            for var_id in sorted(conds_by_var):
                writer_claims, _ = _writer_claims_for_var(prod, var_id)
                if not writer_claims:
                    continue

                if len(edges) >= active_limits.max_dependencies:
                    issues.append(
                        StateValidationIssue(
                            "DEPENDENCY_LIMIT_EXCEEDED",
                            ValidationIssueSeverity.WARNING,
                            "state_model",
                            model.model_id,
                            f"Reached max_dependencies limit ({active_limits.max_dependencies}).",
                        )
                    )
                    truncated = True
                    break

                var_def = var_by_id[var_id]
                kind = (
                    DependencyKind.DATA_PRODUCER_CONSUMER
                    if var_def.var_type is StateVarType.IDENTIFIER
                    else DependencyKind.PRECONDITION_STATE
                )
                cons_conds = conds_by_var[var_id]
                supporting = tuple(writer_claims + [c.source_claim for c in cons_conds])
                dep = FeatureDependency(
                    dependency_id=f"DEP-{prod.transition_id}-{cons.transition_id}-{var_id}",
                    producer_transition_id=prod.transition_id,
                    consumer_transition_id=cons.transition_id,
                    shared_var_id=var_id,
                    kind=kind,
                    supporting_claims=supporting,
                )
                strength, dep_issue = _classify_edge_strength(
                    prod,
                    cons,
                    var_id,
                    writer_claims,
                    cons_conds,
                    sim_cache[prod.transition_id],
                    model,
                    initial_state,
                    spec,
                )
                if dep_issue is not None:
                    issues.append(dep_issue)
                edges.append(TypedDependencyEdge(dependency=dep, strength=strength))
            if truncated:
                break

    invariant_pairs: list[InvariantInteractionPair] = []
    for inv in sorted(model.invariants, key=lambda i: i.invariant_id):
        if inv.condition is None:
            continue
        shared_var_id = inv.condition.var_id
        mutating: list[tuple[StateTransition, list[ClaimSourceRef]]] = []
        for tr in sorted_transitions:
            m_claims = [m.source_claim for m in tr.mutations if m.var_id == shared_var_id]
            if m_claims:
                mutating.append((tr, m_claims))

        for idx_a in range(len(mutating)):
            tr_a, claims_a = mutating[idx_a]
            for idx_b in range(idx_a + 1, len(mutating)):
                tr_b, claims_b = mutating[idx_b]
                pair = InvariantInteractionPair(
                    pair_id=f"PAIR-{inv.invariant_id}-{tr_a.transition_id}-{tr_b.transition_id}",
                    transition_a_id=tr_a.transition_id,
                    transition_b_id=tr_b.transition_id,
                    shared_var_id=shared_var_id,
                    invariant_id=inv.invariant_id,
                    supporting_claims=tuple([inv.source_claim, *claims_a, *claims_b]),
                )
                pair_issues = validate_invariant_interaction_pair(pair, model, spec=spec)
                issues.extend(pair_issues)
                if not any(
                    i.severity is ValidationIssueSeverity.ERROR for i in pair_issues
                ):
                    invariant_pairs.append(pair)

    adj_map: dict[str, list[str]] = {tr.transition_id: [] for tr in sorted_transitions}
    for edge in edges:
        src = edge.dependency.producer_transition_id
        dst = edge.dependency.consumer_transition_id
        if dst not in adj_map[src]:
            adj_map[src].append(dst)
    adjacency = {k: tuple(sorted(v)) for k, v in adj_map.items()}

    has_error = any(i.severity is ValidationIssueSeverity.ERROR for i in issues)
    return DependencyGraphResult(
        edges=tuple(edges),
        invariant_pairs=tuple(invariant_pairs),
        adjacency=adjacency,
        issues=tuple(issues),
        is_valid=not has_error,
        truncated=truncated,
    )
