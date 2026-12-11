"""Pure, immutable abstract-state simulator for StateFlow (M6.3).

Simulates abstract model transitions deterministically without executing candidate
code or inventing default initial values.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType

from featureguard.requirements.models import ProvenanceKind
from featureguard.stateflow.models import (
    ComparisonOp,
    EntityLifecycleEffect,
    EntityLifecycleOp,
    InitialStateSetup,
    JsonScalar,
    MutationOp,
    StateCondition,
    StateModel,
    StateMutation,
    StateVariable,
    TriBool,
)
from featureguard.stateflow.validator import (
    StateValidationIssue,
    ValidationIssueSeverity,
    _check_scalar_type,
    _is_int_strict,
    validate_state_model,
)


_AUTHORITATIVE_PROVENANCES = frozenset({ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED})


@dataclass(frozen=True)
class UnknownValueType:
    """Immutable sentinel representing an uninitialized or unknown variable value."""

    def __repr__(self) -> str:
        return "UNKNOWN_VALUE"


UNKNOWN_VALUE = UnknownValueType()


class EntityLifecycleState(StrEnum):
    """Abstract existence state of a tracked entity in a scenario."""

    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"


class TransitionOutcomeKind(StrEnum):
    """Outcome of attempting one abstract StateTransition."""

    APPLIED = "applied"
    REJECTED_PRECONDITION_FALSE = "rejected_precondition_false"
    BLOCKED_PRECONDITION_UNKNOWN = "blocked_precondition_unknown"
    REJECTED_INVALID_INPUT = "rejected_invalid_input"


@dataclass(frozen=True)
class AbstractState:
    """Immutable abstract state snapshot over a StateModel."""

    model_id: str
    variables: Mapping[str, JsonScalar] = field(default_factory=lambda: MappingProxyType({}))
    entities: Mapping[str, EntityLifecycleState] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "variables", MappingProxyType(dict(self.variables)))
        object.__setattr__(self, "entities", MappingProxyType(dict(self.entities)))

    def get_var(self, var_id: str) -> JsonScalar | UnknownValueType:
        """Return known scalar value or UNKNOWN_VALUE when uninitialized."""
        return self.variables.get(var_id, UNKNOWN_VALUE)

    def get_entity_state(self, entity_name: str) -> EntityLifecycleState:
        """Return entity lifecycle state (defaults to UNKNOWN)."""
        return self.entities.get(entity_name, EntityLifecycleState.UNKNOWN)


@dataclass(frozen=True)
class SimulationResult:
    """Structured result of simulating one StateTransition."""

    transition_id: str
    precondition_eval: TriBool
    outcome: TransitionOutcomeKind
    resulting_state: AbstractState
    applied_mutations: tuple[StateMutation, ...] = ()
    applied_lifecycle: EntityLifecycleEffect | None = None
    authoritative: bool = False
    issues: tuple[StateValidationIssue, ...] = ()
    notes: tuple[str, ...] = ()


def create_initial_state(
    model: StateModel,
    initial_setup: InitialStateSetup | None = None,
) -> AbstractState:
    """Construct an immutable initial AbstractState without inventing defaults."""
    var_by_id = {v.var_id: v for v in model.variables}
    entity_names = {e.name for e in model.entities}

    init_vars: dict[str, JsonScalar] = {}
    if initial_setup is not None:
        for spec in initial_setup.initial_values:
            var_def = var_by_id.get(spec.var_id)
            if var_def is None:
                raise ValueError(
                    f"InitialValueSpec references unknown variable {spec.var_id!r}."
                )
            if spec.value is not None:
                err = _check_scalar_type(var_def, spec.value)
                if err is not None:
                    raise ValueError(err)
            if spec.var_id in init_vars and init_vars[spec.var_id] != spec.value:
                raise ValueError(
                    f"Conflicting initial values for variable {spec.var_id!r}."
                )
            init_vars[spec.var_id] = spec.value

    init_entities = {name: EntityLifecycleState.UNKNOWN for name in entity_names}
    return AbstractState(
        model_id=model.model_id,
        variables=init_vars,
        entities=init_entities,
    )


def _strict_scalar_equal(a: JsonScalar, b: JsonScalar) -> bool:
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    return a == b


def evaluate_condition(
    cond: StateCondition,
    state: AbstractState,
    var_def: StateVariable,
) -> TriBool:
    """Evaluate a typed StateCondition using three-valued logic (TRUE/FALSE/UNKNOWN)."""
    if cond.var_id != var_def.var_id:
        raise ValueError(
            f"Condition var_id {cond.var_id!r} does not match variable {var_def.var_id!r}."
        )

    actual = state.get_var(cond.var_id)
    if isinstance(actual, UnknownValueType):
        return TriBool.UNKNOWN

    op = cond.operator
    if op is ComparisonOp.IS_PRESENT:
        return TriBool.TRUE if actual is not None else TriBool.FALSE
    if op is ComparisonOp.IS_ABSENT:
        return TriBool.TRUE if actual is None else TriBool.FALSE

    if op is ComparisonOp.EQ:
        return TriBool.TRUE if _strict_scalar_equal(actual, cond.expected_value) else TriBool.FALSE  # type: ignore[arg-type]
    if op is ComparisonOp.NEQ:
        return TriBool.FALSE if _strict_scalar_equal(actual, cond.expected_value) else TriBool.TRUE  # type: ignore[arg-type]

    if op in {ComparisonOp.IN, ComparisonOp.NOT_IN}:
        if not isinstance(cond.expected_value, tuple):
            return TriBool.UNKNOWN
        matched = any(_strict_scalar_equal(actual, item) for item in cond.expected_value)  # type: ignore[arg-type]
        if op is ComparisonOp.IN:
            return TriBool.TRUE if matched else TriBool.FALSE
        return TriBool.FALSE if matched else TriBool.TRUE

    # Numeric comparisons
    if not _is_int_strict(actual) or not _is_int_strict(cond.expected_value):
        return TriBool.FALSE if actual is None else TriBool.UNKNOWN
    a_int: int = actual  # type: ignore[assignment]
    e_int: int = cond.expected_value  # type: ignore[assignment]
    if op is ComparisonOp.GT:
        return TriBool.TRUE if a_int > e_int else TriBool.FALSE
    if op is ComparisonOp.GTE:
        return TriBool.TRUE if a_int >= e_int else TriBool.FALSE
    if op is ComparisonOp.LT:
        return TriBool.TRUE if a_int < e_int else TriBool.FALSE
    if op is ComparisonOp.LTE:
        return TriBool.TRUE if a_int <= e_int else TriBool.FALSE
    return TriBool.UNKNOWN


def simulate_transition(
    model: StateModel,
    state: AbstractState,
    transition_id: str,
) -> SimulationResult:
    """Deterministically simulate a single StateTransition without mutating ``state``."""
    if state.model_id != model.model_id:
        raise ValueError(
            f"AbstractState.model_id {state.model_id!r} does not match StateModel.model_id {model.model_id!r}."
        )
    transition = next(
        (t for t in model.transitions if t.transition_id == transition_id), None
    )
    if transition is None:
        raise ValueError(f"Unknown transition_id {transition_id!r} in StateModel {model.model_id!r}.")

    validation = validate_state_model(model)
    if not validation.is_valid:
        error_issues = tuple(
            i for i in validation.issues if i.severity is ValidationIssueSeverity.ERROR
        )
        return SimulationResult(
            transition_id=transition_id,
            precondition_eval=TriBool.UNKNOWN,
            outcome=TransitionOutcomeKind.REJECTED_INVALID_INPUT,
            resulting_state=state,
            issues=error_issues,
            notes=("StateModel failed structural or type validation.",),
        )

    var_by_id = {v.var_id: v for v in model.variables}
    pre_evals = [
        evaluate_condition(cond, state, var_by_id[cond.var_id])
        for cond in transition.preconditions
    ]
    if any(ev is TriBool.FALSE for ev in pre_evals):
        return SimulationResult(
            transition_id=transition_id,
            precondition_eval=TriBool.FALSE,
            outcome=TransitionOutcomeKind.REJECTED_PRECONDITION_FALSE,
            resulting_state=state,
            notes=("One or more preconditions evaluated FALSE.",),
        )
    if any(ev is TriBool.UNKNOWN for ev in pre_evals):
        return SimulationResult(
            transition_id=transition_id,
            precondition_eval=TriBool.UNKNOWN,
            outcome=TransitionOutcomeKind.BLOCKED_PRECONDITION_UNKNOWN,
            resulting_state=state,
            notes=("One or more preconditions evaluated UNKNOWN; transition blocked.",),
        )

    next_entities = dict(state.entities)
    applied_lifecycle: EntityLifecycleEffect | None = None
    if transition.lifecycle_effect is not None:
        le = transition.lifecycle_effect
        cur_life = state.get_entity_state(le.entity_name)
        if le.operation is EntityLifecycleOp.CREATE:
            if cur_life is EntityLifecycleState.PRESENT:
                return SimulationResult(
                    transition_id=transition_id,
                    precondition_eval=TriBool.FALSE,
                    outcome=TransitionOutcomeKind.REJECTED_PRECONDITION_FALSE,
                    resulting_state=state,
                    issues=(
                        StateValidationIssue(
                            "ENTITY_ALREADY_PRESENT",
                            ValidationIssueSeverity.WARNING,
                            "lifecycle_effect",
                            transition_id,
                            f"Entity {le.entity_name!r} is already PRESENT.",
                        ),
                    ),
                    notes=(f"Cannot CREATE entity {le.entity_name!r}: already PRESENT.",),
                )
            next_entities[le.entity_name] = EntityLifecycleState.PRESENT
            applied_lifecycle = le
        elif le.operation is EntityLifecycleOp.DELETE:
            if cur_life is EntityLifecycleState.ABSENT:
                return SimulationResult(
                    transition_id=transition_id,
                    precondition_eval=TriBool.FALSE,
                    outcome=TransitionOutcomeKind.REJECTED_PRECONDITION_FALSE,
                    resulting_state=state,
                    issues=(
                        StateValidationIssue(
                            "ENTITY_ALREADY_ABSENT",
                            ValidationIssueSeverity.WARNING,
                            "lifecycle_effect",
                            transition_id,
                            f"Entity {le.entity_name!r} is already ABSENT.",
                        ),
                    ),
                    notes=(f"Cannot DELETE entity {le.entity_name!r}: already ABSENT.",),
                )
            next_entities[le.entity_name] = EntityLifecycleState.ABSENT
            applied_lifecycle = le

    next_vars = dict(state.variables)
    applied_mutations: list[StateMutation] = []
    notes: list[str] = []

    for mut in transition.mutations:
        if mut.operation is MutationOp.SET:
            next_vars[mut.var_id] = mut.operand
            applied_mutations.append(mut)
        else:
            cur_val = state.get_var(mut.var_id)
            if isinstance(cur_val, UnknownValueType):
                notes.append(
                    f"Variable {mut.var_id!r} is UNKNOWN; {mut.operation.value} did not invent a default."
                )
                continue
            if not _is_int_strict(cur_val):
                return SimulationResult(
                    transition_id=transition_id,
                    precondition_eval=TriBool.TRUE,
                    outcome=TransitionOutcomeKind.REJECTED_INVALID_INPUT,
                    resulting_state=state,
                    issues=(
                        StateValidationIssue(
                            "INVALID_ARITHMETIC_STATE",
                            ValidationIssueSeverity.ERROR,
                            "mutation",
                            mut.mutation_id,
                            f"Cannot apply {mut.operation.value} to non-integer value on {mut.var_id!r}.",
                        ),
                    ),
                    notes=(f"Aborted atomically: {mut.var_id!r} holds non-integer value.",),
                )
            delta = mut.operand if mut.operation is MutationOp.INCREMENT else -mut.operand  # type: ignore[operator]
            next_vars[mut.var_id] = cur_val + delta  # type: ignore[operator]
            applied_mutations.append(mut)

    is_auth = transition.action_claim.provenance in _AUTHORITATIVE_PROVENANCES and all(
        c.source_claim.provenance in _AUTHORITATIVE_PROVENANCES
        for c in transition.preconditions
    ) and all(
        m.source_claim.provenance in _AUTHORITATIVE_PROVENANCES for m in applied_mutations
    ) and (
        applied_lifecycle is None
        or applied_lifecycle.source_claim.provenance in _AUTHORITATIVE_PROVENANCES
    )

    new_state = AbstractState(
        model_id=model.model_id,
        variables=next_vars,
        entities=next_entities,
    )
    return SimulationResult(
        transition_id=transition_id,
        precondition_eval=TriBool.TRUE,
        outcome=TransitionOutcomeKind.APPLIED,
        resulting_state=new_state,
        applied_mutations=tuple(applied_mutations),
        applied_lifecycle=applied_lifecycle,
        authoritative=is_auth,
        notes=tuple(notes),
    )
