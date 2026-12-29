"""Deterministic, bounded scenario generator for FeatureGuard StateFlow (M6.5C).

Uses validated StateModels, typed DependencyGraphResults, and the pure
AbstractState simulator without inventing initial values, HTTP statuses, or
authoritative Oracle assertions.
"""

from dataclasses import dataclass
import hashlib

from featureguard.requirements.models import ExpectedBehaviourSpec, ProvenanceKind
from featureguard.stateflow.config import StateFlowLimits
from featureguard.stateflow.dependencies import DependencyGraphResult
from featureguard.stateflow.models import (
    CandidateScenario,
    ComparisonOp,
    DependencyStrength,
    InitialStateSetup,
    InitialValueSourceKind,
    MutationOp,
    ObservationExpectation,
    ScenarioCategory,
    ScenarioStep,
    StateModel,
    StateTransition,
    StateVarType,
    TriBool,
    ValidatedScenario,
)
from featureguard.stateflow.simulator import (
    TransitionOutcomeKind,
    create_initial_state,
    simulate_transition,
)
from featureguard.stateflow.validator import (
    StateValidationIssue,
    ValidationIssueSeverity,
    validate_state_model,
)


_AUTHORITATIVE_PROVENANCES = frozenset({ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED})
_NUMERIC_OPS = frozenset(
    {ComparisonOp.EQ, ComparisonOp.GT, ComparisonOp.GTE, ComparisonOp.LT, ComparisonOp.LTE}
)


@dataclass(frozen=True)
class ScenarioGenerationResult:
    """Immutable output of bounded deterministic scenario generation."""

    candidates: tuple[CandidateScenario, ...] = ()
    scenarios: tuple[ValidatedScenario, ...] = ()
    diagnostic_scenarios: tuple[ValidatedScenario, ...] = ()
    issues: tuple[StateValidationIssue, ...] = ()
    is_valid: bool = True
    truncated: bool = False


@dataclass(frozen=True)
class _CandidateSpec:
    transition_ids: tuple[str, ...]
    category: ScenarioCategory
    req_id: str
    covered_deps: tuple[str, ...] = ()
    allow_diagnostic: bool = False
    is_boundary: bool = False
    notes: str = ""


def _scenario_id(category: ScenarioCategory, transition_ids: tuple[str, ...], auth: bool) -> str:
    payload = f"{category.value}|{'->'.join(transition_ids)}|auth={auth}"
    return f"SCN-{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:12]}"


def _authoritative_checks_for_transition(
    tr: StateTransition,
    precondition_eval: TriBool,
    *,
    repeated_followup: bool = False,
) -> tuple[ObservationExpectation, ...]:
    if precondition_eval is not TriBool.TRUE:
        return ()
    checks = []
    for obs in tr.expected_observations:
        if (
            obs.source_claim is None
            or obs.source_claim.provenance not in _AUTHORITATIVE_PROVENANCES
        ):
            continue
        if repeated_followup and not obs.source_claim.claim_ref.startswith("constraints["):
            continue
        checks.append(obs)
    return tuple(checks)


def is_authoritative_stateless_transition(tr: StateTransition) -> bool:
    """Return True for a stateless transition eligible for one single-step authoritative scenario."""
    return (
        tr.action_claim.provenance in _AUTHORITATIVE_PROVENANCES
        and any(
            s.source_claim.provenance in _AUTHORITATIVE_PROVENANCES
            for s in tr.expected_statuses
        )
        and not tr.preconditions
        and not tr.mutations
        and tr.lifecycle_effect is None
        and not tr.postconditions
    )


def _has_explicit_repeated_evidence(tr: StateTransition) -> bool:
    for ref in (
        *(c.source_claim for c in tr.preconditions),
        *(s.source_claim for s in tr.expected_statuses),
        *(o.source_claim for o in tr.expected_observations if o.source_claim is not None),
    ):
        if (
            ref.claim_ref.startswith("constraints[")
            and ref.provenance in _AUTHORITATIVE_PROVENANCES
        ):
            return True
    return False


def _validate_graph_matches_model(
    model: StateModel,
    graph: DependencyGraphResult,
) -> list[StateValidationIssue]:
    issues: list[StateValidationIssue] = []
    t_ids = {t.transition_id for t in model.transitions}
    v_ids = {v.var_id for v in model.variables}
    inv_ids = {i.invariant_id for i in model.invariants}
    for edge in graph.edges:
        dep = edge.dependency
        if (
            dep.producer_transition_id not in t_ids
            or dep.consumer_transition_id not in t_ids
            or dep.shared_var_id not in v_ids
        ):
            issues.append(
                StateValidationIssue(
                    "INVALID_DEPENDENCY_GRAPH",
                    ValidationIssueSeverity.ERROR,
                    "dependency",
                    dep.dependency_id,
                    "Dependency edge references transition or variable missing from StateModel.",
                )
            )
    for pair in graph.invariant_pairs:
        if (
            pair.transition_a_id not in t_ids
            or pair.transition_b_id not in t_ids
            or pair.shared_var_id not in v_ids
            or pair.invariant_id not in inv_ids
        ):
            issues.append(
                StateValidationIssue(
                    "INVALID_DEPENDENCY_GRAPH",
                    ValidationIssueSeverity.ERROR,
                    "invariant_pair",
                    pair.pair_id,
                    "InvariantInteractionPair references transition, variable, or invariant missing from StateModel.",
                )
            )
    return issues


def _simulate_candidate(
    spec_cand: _CandidateSpec,
    model: StateModel,
    initial_setup: InitialStateSetup | None,
    dep_strength_by_id: dict[str, DependencyStrength],
    dep_auth_by_id: dict[str, bool],
) -> tuple[CandidateScenario, ValidatedScenario | None, list[StateValidationIssue]]:
    cand_id = _scenario_id(spec_cand.category, spec_cand.transition_ids, not spec_cand.allow_diagnostic)
    candidate = CandidateScenario(
        scenario_id=cand_id,
        transition_ids=spec_cand.transition_ids,
        category=spec_cand.category,
        source_label="diagnostic_heuristic" if spec_cand.allow_diagnostic else "deterministic",
        notes=spec_cand.notes,
    )

    state = create_initial_state(model, initial_setup)
    tr_by_id = {t.transition_id: t for t in model.transitions}
    steps: list[ScenarioStep] = []
    reasons: list[str] = []
    all_steps_auth = not spec_cand.allow_diagnostic
    issues: list[StateValidationIssue] = []

    for idx, tid in enumerate(spec_cand.transition_ids):
        tr = tr_by_id[tid]
        sim_res = simulate_transition(model, state, tid)
        if sim_res.outcome is TransitionOutcomeKind.REJECTED_INVALID_INPUT:
            issues.extend(sim_res.issues)
            return candidate, None, issues

        is_last_boundary = spec_cand.is_boundary and idx == len(spec_cand.transition_ids) - 1
        step_auth = (
            sim_res.authoritative
            and sim_res.precondition_eval is TriBool.TRUE
            and not spec_cand.allow_diagnostic
        )
        if is_last_boundary and sim_res.precondition_eval is TriBool.FALSE:
            step_auth = tr.action_claim.provenance in _AUTHORITATIVE_PROVENANCES and all(
                c.source_claim.provenance in _AUTHORITATIVE_PROVENANCES for c in tr.preconditions
            )
            if not step_auth:
                reasons.append(f"Step {idx} ({tid}) boundary condition lacks authoritative provenance.")
        elif sim_res.precondition_eval is not TriBool.TRUE:
            all_steps_auth = False
            reasons.append(
                f"Step {idx} ({tid}) precondition evaluated {sim_res.precondition_eval.value}."
            )
        elif not sim_res.authoritative:
            all_steps_auth = False
            reasons.append(f"Step {idx} ({tid}) contains non-authoritative model elements.")

        checks = _authoritative_checks_for_transition(
            tr,
            sim_res.precondition_eval,
            repeated_followup=(spec_cand.category is ScenarioCategory.REPEATED_ACTION and idx > 0),
        )
        steps.append(
            ScenarioStep(
                step_index=idx,
                transition_id=tid,
                precondition_eval=sim_res.precondition_eval,
                expected_checks=checks,
                authoritative=step_auth,
            )
        )
        state = sim_res.resulting_state

    for dep_id in spec_cand.covered_deps:
        if dep_strength_by_id.get(dep_id) is not DependencyStrength.PROVEN_ENABLING:
            all_steps_auth = False
            reasons.append(f"Dependency {dep_id} is not PROVEN_ENABLING.")
        if not dep_auth_by_id.get(dep_id, False):
            all_steps_auth = False
            reasons.append(f"Dependency {dep_id} has non-authoritative claims.")

    is_auth = all_steps_auth and not reasons
    priority = (
        (100 if is_auth else 10)
        + (20 if spec_cand.covered_deps else 0)
        + (10 if spec_cand.category in {ScenarioCategory.CROSS_FEATURE, ScenarioCategory.BOUNDARY} else 0)
    )
    validated = ValidatedScenario(
        scenario_id=_scenario_id(spec_cand.category, spec_cand.transition_ids, is_auth),
        steps=tuple(steps),
        category=spec_cand.category,
        authoritative=is_auth,
        priority=priority,
        covered_transition_ids=tuple(dict.fromkeys(spec_cand.transition_ids)),
        covered_dependency_ids=spec_cand.covered_deps,
        uncovered_reasons=tuple(reasons),
    )
    return candidate, validated, issues


def generate_scenarios(
    model: StateModel,
    dependency_graph: DependencyGraphResult,
    *,
    spec: ExpectedBehaviourSpec | None = None,
    initial_setup: InitialStateSetup | None = None,
    limits: StateFlowLimits | None = None,
    include_diagnostic: bool = False,
) -> ScenarioGenerationResult:
    """Deterministically generate bounded CandidateScenarios and ValidatedScenarios."""
    if not isinstance(model, StateModel):
        raise ValueError("model must be a StateModel instance.")
    if not isinstance(dependency_graph, DependencyGraphResult):
        raise ValueError("dependency_graph must be a DependencyGraphResult instance.")
    active_limits = limits if limits is not None else StateFlowLimits()
    if not isinstance(active_limits, StateFlowLimits):
        raise ValueError("limits must be a StateFlowLimits instance.")

    validation = validate_state_model(model, spec=spec, limits=active_limits)
    issues: list[StateValidationIssue] = list(validation.issues)
    issues.extend(_validate_graph_matches_model(model, dependency_graph))

    if not validation.is_valid or not dependency_graph.is_valid or any(
        i.severity is ValidationIssueSeverity.ERROR for i in issues
    ):
        return ScenarioGenerationResult(issues=tuple(issues), is_valid=False)

    sorted_transitions = sorted(model.transitions, key=lambda t: t.transition_id)
    has_stateless_authoritative = (
        not model.variables
        and any(is_authoritative_stateless_transition(tr) for tr in sorted_transitions)
    )

    # Skeleton model (e.g. M6.4 model_builder output with no typed variables)
    if not model.variables:
        issues.append(
            StateValidationIssue(
                "SKELETON_MODEL_NO_TYPED_STATE",
                ValidationIssueSeverity.INFO,
                "state_model",
                model.model_id,
                "StateModel has no typed variables; no authoritative multi-step scenarios can be generated.",
            )
        )
        if not include_diagnostic and not has_stateless_authoritative:
            return ScenarioGenerationResult(issues=tuple(issues), is_valid=True)

    proven_edges = [
        e for e in dependency_graph.edges if e.strength is DependencyStrength.PROVEN_ENABLING
    ]
    proven_adj: dict[str, list[tuple[str, str]]] = {}
    for edge in proven_edges:
        dep = edge.dependency
        proven_adj.setdefault(dep.producer_transition_id, []).append(
            (dep.consumer_transition_id, dep.dependency_id)
        )
    for k in proven_adj:
        proven_adj[k].sort()

    dep_strength_by_id = {
        e.dependency.dependency_id: e.strength for e in dependency_graph.edges
    }
    dep_auth_by_id = {
        e.dependency.dependency_id: all(
            c.provenance in _AUTHORITATIVE_PROVENANCES for c in e.dependency.supporting_claims
        )
        for e in dependency_graph.edges
    }

    raw_candidates: list[_CandidateSpec] = []

    # A. Single-transition scenarios
    for tr in sorted_transitions:
        if not model.variables:
            if is_authoritative_stateless_transition(tr):
                raw_candidates.append(
                    _CandidateSpec(
                        transition_ids=(tr.transition_id,),
                        category=ScenarioCategory.HAPPY_PATH,
                        req_id=tr.action_claim.requirement_id,
                        allow_diagnostic=False,
                    )
                )
            elif include_diagnostic:
                raw_candidates.append(
                    _CandidateSpec(
                        transition_ids=(tr.transition_id,),
                        category=ScenarioCategory.HAPPY_PATH,
                        req_id=tr.action_claim.requirement_id,
                        allow_diagnostic=True,
                    )
                )
        else:
            raw_candidates.append(
                _CandidateSpec(
                    transition_ids=(tr.transition_id,),
                    category=ScenarioCategory.HAPPY_PATH,
                    req_id=tr.action_claim.requirement_id,
                    allow_diagnostic=False,
                )
            )

    if model.variables:
        # B. Proven dependency chains (with depth and cycle control)
        def _dfs_chains(
            cur_tid: str,
            path: list[str],
            deps: list[str],
            active: set[str],
            origin_req: str,
        ) -> None:
            if len(deps) >= active_limits.max_graph_depth or len(path) >= active_limits.max_transitions_per_scenario:
                return
            for nxt_tid, dep_id in proven_adj.get(cur_tid, ()):
                if nxt_tid in active:
                    issues.append(
                        StateValidationIssue(
                            "DEPENDENCY_CYCLE_STOPPED",
                            ValidationIssueSeverity.INFO,
                            "dependency",
                            dep_id,
                            f"Stopped chain traversal at cycle edge {cur_tid!r} -> {nxt_tid!r}.",
                        )
                    )
                    continue
                new_path = [*path, nxt_tid]
                new_deps = [*deps, dep_id]
                raw_candidates.append(
                    _CandidateSpec(
                        transition_ids=tuple(new_path),
                        category=ScenarioCategory.CROSS_FEATURE,
                        req_id=origin_req,
                        covered_deps=tuple(new_deps),
                    )
                )
                active.add(nxt_tid)
                _dfs_chains(nxt_tid, new_path, new_deps, active, origin_req)
                active.remove(nxt_tid)

        for tr in sorted_transitions:
            _dfs_chains(
                tr.transition_id,
                [tr.transition_id],
                [],
                {tr.transition_id},
                tr.action_claim.requirement_id,
            )

        # C. Symmetric invariant interaction pairs (do NOT invent directional order)
        proven_pair_set = {
            (e.dependency.producer_transition_id, e.dependency.consumer_transition_id): e.dependency.dependency_id
            for e in proven_edges
        }
        tr_req_map = {t.transition_id: t.action_claim.requirement_id for t in sorted_transitions}
        for pair in dependency_graph.invariant_pairs:
            a, b = pair.transition_a_id, pair.transition_b_id
            if (a, b) in proven_pair_set:
                raw_candidates.append(
                    _CandidateSpec(
                        transition_ids=(a, b),
                        category=ScenarioCategory.TRANSITION_PAIR,
                        req_id=tr_req_map[a],
                        covered_deps=(proven_pair_set[(a, b)],),
                    )
                )
            elif (b, a) in proven_pair_set:
                raw_candidates.append(
                    _CandidateSpec(
                        transition_ids=(b, a),
                        category=ScenarioCategory.TRANSITION_PAIR,
                        req_id=tr_req_map[b],
                        covered_deps=(proven_pair_set[(b, a)],),
                    )
                )
            else:
                issues.append(
                    StateValidationIssue(
                        "SYMMETRIC_PAIR_NO_PROVEN_ORDER",
                        ValidationIssueSeverity.INFO,
                        "invariant_pair",
                        pair.pair_id,
                        f"Symmetric pair {pair.pair_id!r} has no proven causal order.",
                    )
                )
                if include_diagnostic:
                    raw_candidates.append(
                        _CandidateSpec(
                            transition_ids=(a, b),
                            category=ScenarioCategory.TRANSITION_PAIR,
                            req_id=tr_req_map[a],
                            allow_diagnostic=True,
                            notes="Diagnostic symmetric invariant pair without proven causal order.",
                        )
                    )

        # D. Diagnostic shared-entity heuristics
        if include_diagnostic:
            for i in range(len(sorted_transitions)):
                for j in range(i + 1, len(sorted_transitions)):
                    ta, tb = sorted_transitions[i], sorted_transitions[j]
                    if (
                        ta.entity_name is not None
                        and ta.entity_name == tb.entity_name
                        and (ta.transition_id, tb.transition_id) not in proven_pair_set
                    ):
                        raw_candidates.append(
                            _CandidateSpec(
                                transition_ids=(ta.transition_id, tb.transition_id),
                                category=ScenarioCategory.CROSS_FEATURE,
                                req_id=ta.action_claim.requirement_id,
                                allow_diagnostic=True,
                                notes=f"Diagnostic shared-entity heuristic on {ta.entity_name!r}.",
                            )
                        )

        # E1. Repeated-action scenarios (only with explicit constraint evidence)
        for tr in sorted_transitions:
            if _has_explicit_repeated_evidence(tr) and 2 <= active_limits.max_transitions_per_scenario:
                raw_candidates.append(
                    _CandidateSpec(
                        transition_ids=(tr.transition_id, tr.transition_id),
                        category=ScenarioCategory.REPEATED_ACTION,
                        req_id=tr.action_claim.requirement_id,
                    )
                )

        # E2. Boundary scenarios (requires explicit INTEGER InitialValueSpec + typed decrement/increment + numeric condition)
        if initial_setup is not None:
            init_int_vars = {
                iv.var_id: iv.value
                for iv in initial_setup.initial_values
                if iv.source_kind in {InitialValueSourceKind.REQUIREMENT_EXPLICIT, InitialValueSourceKind.SETUP_FIXTURE}
                and isinstance(iv.value, int)
                and not isinstance(iv.value, bool)
            }
            var_by_id = {v.var_id: v for v in model.variables}
            for tr in sorted_transitions:
                for mut in tr.mutations:
                    if (
                        mut.var_id in init_int_vars
                        and var_by_id[mut.var_id].var_type is StateVarType.INTEGER
                        and mut.operation in {MutationOp.INCREMENT, MutationOp.DECREMENT}
                        and any(
                            c.var_id == mut.var_id and c.operator in _NUMERIC_OPS
                            for c in tr.preconditions
                        )
                    ):
                        # Simulate repeating tr until precondition fails or cap reached
                        sim_state = create_initial_state(model, initial_setup)
                        seq: list[str] = []
                        while len(seq) < active_limits.max_transitions_per_scenario:
                            seq.append(tr.transition_id)
                            step_res = simulate_transition(model, sim_state, tr.transition_id)
                            if step_res.outcome is not TransitionOutcomeKind.APPLIED:
                                break
                            sim_state = step_res.resulting_state
                        if len(seq) >= 2:
                            raw_candidates.append(
                                _CandidateSpec(
                                    transition_ids=tuple(seq),
                                    category=ScenarioCategory.BOUNDARY,
                                    req_id=tr.action_claim.requirement_id,
                                    is_boundary=True,
                                )
                            )
                        break

    # Deduplicate raw candidates deterministically
    deduped_specs: dict[tuple[ScenarioCategory, tuple[str, ...], bool], _CandidateSpec] = {}
    for spec_cand in raw_candidates:
        key = (spec_cand.category, spec_cand.transition_ids, spec_cand.allow_diagnostic)
        deduped_specs.setdefault(key, spec_cand)

    # Group by requirement and apply per-requirement cap first
    by_req: dict[str, list[_CandidateSpec]] = {}
    for spec_cand in deduped_specs.values():
        by_req.setdefault(spec_cand.req_id, []).append(spec_cand)

    per_req_capped: list[_CandidateSpec] = []
    for req_id in sorted(by_req):
        items = sorted(
            by_req[req_id],
            key=lambda s: (s.allow_diagnostic, s.category.value, len(s.transition_ids), s.transition_ids),
        )
        if len(items) > active_limits.max_variants_per_requirement:
            issues.append(
                StateValidationIssue(
                    "REQUIREMENT_VARIANT_LIMIT_EXCEEDED",
                    ValidationIssueSeverity.INFO,
                    "requirement",
                    req_id,
                    f"Requirement {req_id} exceeded max_variants_per_requirement "
                    f"({active_limits.max_variants_per_requirement}).",
                )
            )
            items = items[: active_limits.max_variants_per_requirement]
        per_req_capped.extend(items)

    candidates: list[CandidateScenario] = []
    auth_scenarios: list[ValidatedScenario] = []
    diag_scenarios: list[ValidatedScenario] = []

    for spec_cand in per_req_capped:
        cand, val, sim_issues = _simulate_candidate(
            spec_cand, model, initial_setup, dep_strength_by_id, dep_auth_by_id
        )
        candidates.append(cand)
        issues.extend(sim_issues)
        if val is None:
            continue
        if val.authoritative:
            auth_scenarios.append(val)
        elif include_diagnostic:
            diag_scenarios.append(val)

    auth_scenarios.sort(key=lambda s: (-s.priority, len(s.steps), s.scenario_id))
    diag_scenarios.sort(key=lambda s: (-s.priority, len(s.steps), s.scenario_id))

    truncated = False
    if len(auth_scenarios) > active_limits.max_scenarios:
        auth_scenarios = auth_scenarios[: active_limits.max_scenarios]
        truncated = True
        issues.append(
            StateValidationIssue(
                "SCENARIO_LIMIT_EXCEEDED",
                ValidationIssueSeverity.WARNING,
                "state_model",
                model.model_id,
                f"Authoritative scenarios truncated to max_scenarios ({active_limits.max_scenarios}).",
            )
        )

    remaining_diag_cap = max(0, active_limits.max_scenarios - len(auth_scenarios))
    if len(diag_scenarios) > remaining_diag_cap:
        diag_scenarios = diag_scenarios[:remaining_diag_cap]
        truncated = True
        issues.append(
            StateValidationIssue(
                "SCENARIO_LIMIT_EXCEEDED",
                ValidationIssueSeverity.WARNING,
                "state_model",
                model.model_id,
                f"Diagnostic scenarios truncated by max_scenarios ({active_limits.max_scenarios}).",
            )
        )

    return ScenarioGenerationResult(
        candidates=tuple(candidates),
        scenarios=tuple(auth_scenarios),
        diagnostic_scenarios=tuple(diag_scenarios),
        issues=tuple(issues),
        is_valid=True,
        truncated=truncated,
    )
