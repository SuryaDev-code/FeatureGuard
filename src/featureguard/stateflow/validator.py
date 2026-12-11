"""Deterministic structural, type, provenance, and conflict validator for StateModel."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
import re

from featureguard.requirements.models import ExpectedBehaviourSpec, ProvenanceKind
from featureguard.stateflow.config import StateFlowLimits
from featureguard.stateflow.models import (
    ClaimSourceRef,
    ComparisonOp,
    InvariantInteractionPair,
    JsonValue,
    MutationOp,
    StateCondition,
    StateModel,
    StateMutation,
    StateTransition,
    StateVariable,
    StateVarType,
    freeze_json_value,
)


_AUTHORITATIVE_PROVENANCES = frozenset({ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED})
_CLAIM_INDEX_RE = re.compile(
    r"^(preconditions|expected_outcomes|constraints|invariants|global_invariants)\[(0|[1-9][0-9]*)\]$"
)


class ValidationIssueSeverity(StrEnum):
    """Severity of a StateModel validation or simulation issue."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True)
class StateValidationIssue:
    """Structured validation or simulation issue with stable machine-readable code."""

    code: str
    severity: ValidationIssueSeverity
    element_kind: str
    element_id: str
    message: str


@dataclass(frozen=True)
class StateModelValidationResult:
    """Deterministic validation result separating structural validity from authority."""

    is_valid: bool
    is_fully_authoritative: bool
    issues: tuple[StateValidationIssue, ...] = ()


def _is_int_strict(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_scalar_type(var: StateVariable, value: JsonValue) -> str | None:
    if var.var_type is StateVarType.INTEGER:
        if not _is_int_strict(value):
            return f"Variable {var.var_id!r} requires INTEGER, got {type(value).__name__}."
        return None
    if var.var_type is StateVarType.STRING:
        if not isinstance(value, str):
            return f"Variable {var.var_id!r} requires STRING, got {type(value).__name__}."
        return None
    if var.var_type is StateVarType.ENUM:
        if not isinstance(value, str):
            return f"Variable {var.var_id!r} requires ENUM string, got {type(value).__name__}."
        if value not in var.allowed_values:
            return f"Value {value!r} is not in ENUM allowed_values {var.allowed_values} for {var.var_id!r}."
        return None
    if var.var_type is StateVarType.BOOLEAN:
        if not isinstance(value, bool):
            return f"Variable {var.var_id!r} requires BOOLEAN, got {type(value).__name__}."
        return None
    if var.var_type is StateVarType.IDENTIFIER:
        if not (isinstance(value, str) or _is_int_strict(value)):
            return f"Variable {var.var_id!r} requires IDENTIFIER (str or int), got {type(value).__name__}."
        if isinstance(value, str) and not value.strip():
            return f"IDENTIFIER variable {var.var_id!r} cannot use an empty string."
        return None
    return f"Unsupported variable type {var.var_type!r}."


def _validate_claim_ref_against_spec(
    ref: ClaimSourceRef,
    element_kind: str,
    element_id: str,
    spec: ExpectedBehaviourSpec,
    issues: list[StateValidationIssue],
) -> None:
    req_map = {r.requirement_id: r for r in spec.requirements}
    if ref.claim_ref.startswith("global_invariants["):
        match = _CLAIM_INDEX_RE.match(ref.claim_ref)
        if match is None or int(match.group(2)) >= len(spec.global_invariants):
            issues.append(
                StateValidationIssue(
                    "DANGLING_CLAIM_REF",
                    ValidationIssueSeverity.ERROR,
                    element_kind,
                    element_id,
                    f"Unknown global invariant claim_ref {ref.claim_ref!r}.",
                )
            )
            return
        actual_prov = spec.global_invariants[int(match.group(2))].provenance
        if ref.provenance is not actual_prov:
            issues.append(
                StateValidationIssue(
                    "PROVENANCE_MISMATCH",
                    ValidationIssueSeverity.ERROR,
                    element_kind,
                    element_id,
                    f"Claim {ref.claim_ref} has provenance {actual_prov.value}, "
                    f"not {ref.provenance.value}.",
                )
            )
        return

    req = req_map.get(ref.requirement_id)
    if req is None:
        issues.append(
            StateValidationIssue(
                "DANGLING_CLAIM_REF",
                ValidationIssueSeverity.ERROR,
                element_kind,
                element_id,
                f"Unknown requirement_id {ref.requirement_id!r}.",
            )
        )
        return

    actual_claim_clar_id: str | None = None
    if ref.claim_ref == "action":
        actual_prov = req.action.provenance
        actual_claim_clar_id = req.action.clarification_id
    elif ref.claim_ref == "actor":
        if req.actor is None:
            issues.append(
                StateValidationIssue(
                    "DANGLING_CLAIM_REF",
                    ValidationIssueSeverity.ERROR,
                    element_kind,
                    element_id,
                    f"Requirement {ref.requirement_id!r} has actor=None.",
                )
            )
            return
        actual_prov = req.actor.provenance
        actual_claim_clar_id = req.actor.clarification_id
    else:
        match = _CLAIM_INDEX_RE.match(ref.claim_ref)
        if match is None:
            issues.append(
                StateValidationIssue(
                    "INVALID_CLAIM_REF",
                    ValidationIssueSeverity.ERROR,
                    element_kind,
                    element_id,
                    f"Invalid claim_ref syntax {ref.claim_ref!r}.",
                )
            )
            return
        field_name, idx = match.group(1), int(match.group(2))
        collection = getattr(req, field_name, None)
        if collection is None or idx >= len(collection):
            issues.append(
                StateValidationIssue(
                    "DANGLING_CLAIM_REF",
                    ValidationIssueSeverity.ERROR,
                    element_kind,
                    element_id,
                    f"Out-of-range claim_ref {ref.claim_ref!r} on {ref.requirement_id}.",
                )
            )
            return
        target_item = collection[idx]
        actual_prov = target_item.provenance
        actual_claim_clar_id = getattr(target_item, "clarification_id", None)

    if ref.provenance is not actual_prov:
        issues.append(
            StateValidationIssue(
                "PROVENANCE_MISMATCH",
                ValidationIssueSeverity.ERROR,
                element_kind,
                element_id,
                f"Claim {ref.requirement_id}.{ref.claim_ref} has provenance {actual_prov.value}, "
                f"not {ref.provenance.value}.",
            )
        )

    if ref.provenance is ProvenanceKind.CLARIFIED:
        if ref.clarification_id is None:
            issues.append(
                StateValidationIssue(
                    "MISSING_CLARIFICATION_ID",
                    ValidationIssueSeverity.ERROR,
                    element_kind,
                    element_id,
                    f"CLARIFIED claim {ref.requirement_id}.{ref.claim_ref} must carry clarification_id.",
                )
            )
            return
        clar_index = {c.clarification_id: c for c in spec.clarifications_applied}
        record = clar_index.get(ref.clarification_id)
        if record is None:
            issues.append(
                StateValidationIssue(
                    "UNKNOWN_CLARIFICATION_ID",
                    ValidationIssueSeverity.ERROR,
                    element_kind,
                    element_id,
                    f"Clarification {ref.clarification_id!r} not found in spec.clarifications_applied.",
                )
            )
            return
        if record.requirement_id != ref.requirement_id:
            issues.append(
                StateValidationIssue(
                    "CLARIFICATION_REQUIREMENT_MISMATCH",
                    ValidationIssueSeverity.ERROR,
                    element_kind,
                    element_id,
                    f"Clarification {ref.clarification_id!r} belongs to {record.requirement_id!r}, "
                    f"not {ref.requirement_id!r}.",
                )
            )
            return
        if actual_claim_clar_id != ref.clarification_id:
            issues.append(
                StateValidationIssue(
                    "CLARIFICATION_CLAIM_MISMATCH",
                    ValidationIssueSeverity.ERROR,
                    element_kind,
                    element_id,
                    f"Claim {ref.requirement_id}.{ref.claim_ref} references clarification "
                    f"{actual_claim_clar_id!r}, not {ref.clarification_id!r}.",
                )
            )


def _record_authority_issue(
    ref: ClaimSourceRef,
    element_kind: str,
    element_id: str,
    issues: list[StateValidationIssue],
) -> None:
    if ref.provenance not in _AUTHORITATIVE_PROVENANCES:
        sev = (
            ValidationIssueSeverity.WARNING
            if ref.provenance is ProvenanceKind.CONFLICTING
            else ValidationIssueSeverity.INFO
        )
        issues.append(
            StateValidationIssue(
                "NON_AUTHORITATIVE_ELEMENT",
                sev,
                element_kind,
                element_id,
                f"Element uses non-authoritative provenance ({ref.provenance.value}).",
            )
        )


def _validate_condition(
    cond: StateCondition,
    var_by_id: Mapping[str, StateVariable],
    issues: list[StateValidationIssue],
) -> None:
    var = var_by_id.get(cond.var_id)
    if var is None:
        issues.append(
            StateValidationIssue(
                "UNKNOWN_VARIABLE",
                ValidationIssueSeverity.ERROR,
                "condition",
                cond.condition_id,
                f"Condition references unknown variable {cond.var_id!r}.",
            )
        )
        return

    op = cond.operator
    if op in {ComparisonOp.IS_PRESENT, ComparisonOp.IS_ABSENT}:
        if cond.expected_value is not None:
            issues.append(
                StateValidationIssue(
                    "TYPE_INCOMPATIBLE",
                    ValidationIssueSeverity.ERROR,
                    "condition",
                    cond.condition_id,
                    f"Operator {op.value!r} requires expected_value=None.",
                )
            )
        return

    if op in {ComparisonOp.GT, ComparisonOp.GTE, ComparisonOp.LT, ComparisonOp.LTE}:
        if var.var_type is not StateVarType.INTEGER:
            issues.append(
                StateValidationIssue(
                    "UNSUPPORTED_OPERATOR",
                    ValidationIssueSeverity.ERROR,
                    "condition",
                    cond.condition_id,
                    f"Numeric operator {op.value!r} is not valid for {var.var_type.value}.",
                )
            )
            return
        err = _check_scalar_type(var, cond.expected_value)
        if err:
            issues.append(
                StateValidationIssue(
                    "TYPE_INCOMPATIBLE",
                    ValidationIssueSeverity.ERROR,
                    "condition",
                    cond.condition_id,
                    err,
                )
            )
        return

    if op in {ComparisonOp.IN, ComparisonOp.NOT_IN}:
        if var.var_type is StateVarType.BOOLEAN:
            issues.append(
                StateValidationIssue(
                    "UNSUPPORTED_OPERATOR",
                    ValidationIssueSeverity.ERROR,
                    "condition",
                    cond.condition_id,
                    "IN/NOT_IN operators are not supported for BOOLEAN variables.",
                )
            )
            return
        if not isinstance(cond.expected_value, tuple) or not cond.expected_value:
            issues.append(
                StateValidationIssue(
                    "TYPE_INCOMPATIBLE",
                    ValidationIssueSeverity.ERROR,
                    "condition",
                    cond.condition_id,
                    f"Operator {op.value!r} requires a non-empty tuple of values.",
                )
            )
            return
        for item in cond.expected_value:
            err = _check_scalar_type(var, item)
            if err:
                issues.append(
                    StateValidationIssue(
                        "TYPE_INCOMPATIBLE",
                        ValidationIssueSeverity.ERROR,
                        "condition",
                        cond.condition_id,
                        err,
                    )
                )
                break
        return

    # EQ / NEQ
    if cond.expected_value is None:
        return
    err = _check_scalar_type(var, cond.expected_value)
    if err:
        issues.append(
            StateValidationIssue(
                "TYPE_INCOMPATIBLE",
                ValidationIssueSeverity.ERROR,
                "condition",
                cond.condition_id,
                err,
            )
        )


def _validate_mutation(
    mut: StateMutation,
    var_by_id: Mapping[str, StateVariable],
    issues: list[StateValidationIssue],
) -> None:
    var = var_by_id.get(mut.var_id)
    if var is None:
        issues.append(
            StateValidationIssue(
                "UNKNOWN_VARIABLE",
                ValidationIssueSeverity.ERROR,
                "mutation",
                mut.mutation_id,
                f"Mutation references unknown variable {mut.var_id!r}.",
            )
        )
        return

    if mut.operation in {MutationOp.INCREMENT, MutationOp.DECREMENT}:
        if var.var_type is not StateVarType.INTEGER:
            issues.append(
                StateValidationIssue(
                    "UNSUPPORTED_OPERATOR",
                    ValidationIssueSeverity.ERROR,
                    "mutation",
                    mut.mutation_id,
                    f"{mut.operation.value!r} is only valid for INTEGER variables.",
                )
            )
            return
        if not _is_int_strict(mut.operand) or mut.operand <= 0:  # type: ignore[operator]
            issues.append(
                StateValidationIssue(
                    "TYPE_INCOMPATIBLE",
                    ValidationIssueSeverity.ERROR,
                    "mutation",
                    mut.mutation_id,
                    f"{mut.operation.value!r} requires a positive integer operand.",
                )
            )
        return

    # SET
    if mut.operand is None:
        return
    err = _check_scalar_type(var, mut.operand)
    if err:
        issues.append(
            StateValidationIssue(
                "TYPE_INCOMPATIBLE",
                ValidationIssueSeverity.ERROR,
                "mutation",
                mut.mutation_id,
                err,
            )
        )


def _check_transition_conflicts(
    transition: StateTransition,
    issues: list[StateValidationIssue],
) -> None:
    mut_by_var: dict[str, list[StateMutation]] = {}
    for mut in transition.mutations:
        mut_by_var.setdefault(mut.var_id, []).append(mut)

    for var_id, muts in mut_by_var.items():
        if len(muts) > 1:
            issues.append(
                StateValidationIssue(
                    "CONFLICTING_MUTATION",
                    ValidationIssueSeverity.ERROR,
                    "transition",
                    transition.transition_id,
                    f"Transition {transition.transition_id!r} has multiple mutations on variable {var_id!r}.",
                )
            )

    for cond_group_name, conds in (
        ("preconditions", transition.preconditions),
        ("postconditions", transition.postconditions),
    ):
        eq_by_var: dict[str, set[object]] = {}
        presence_by_var: dict[str, set[ComparisonOp]] = {}
        for cond in conds:
            if cond.operator is ComparisonOp.EQ:
                vals = eq_by_var.setdefault(cond.var_id, set())
                vals.add((type(cond.expected_value), cond.expected_value))
                if len(vals) > 1:
                    issues.append(
                        StateValidationIssue(
                            "CONTRADICTORY_CONDITION",
                            ValidationIssueSeverity.ERROR,
                            "transition",
                            transition.transition_id,
                            f"Transition {transition.transition_id!r} has contradictory EQ {cond_group_name} on {cond.var_id!r}.",
                        )
                    )
            elif cond.operator in {ComparisonOp.IS_PRESENT, ComparisonOp.IS_ABSENT}:
                ops = presence_by_var.setdefault(cond.var_id, set())
                ops.add(cond.operator)
                if len(ops) > 1:
                    issues.append(
                        StateValidationIssue(
                            "CONTRADICTORY_CONDITION",
                            ValidationIssueSeverity.ERROR,
                            "transition",
                            transition.transition_id,
                            f"Transition {transition.transition_id!r} requires {cond.var_id!r} to be both present and absent in {cond_group_name}.",
                        )
                    )


def validate_state_model(
    model: StateModel,
    spec: ExpectedBehaviourSpec | None = None,
    limits: StateFlowLimits | None = None,
) -> StateModelValidationResult:
    """Deterministically validate structural integrity, types, provenance, and conflicts."""
    active_limits = limits if limits is not None else StateFlowLimits()
    issues: list[StateValidationIssue] = []

    if spec is not None and model.spec_id != spec.spec_id:
        issues.append(
            StateValidationIssue(
                "SPEC_ID_MISMATCH",
                ValidationIssueSeverity.ERROR,
                "state_model",
                model.model_id,
                f"StateModel.spec_id {model.spec_id!r} does not match spec.spec_id {spec.spec_id!r}.",
            )
        )

    limit_checks = (
        ("entities", len(model.entities), active_limits.max_entities),
        ("variables", len(model.variables), active_limits.max_state_variables),
        ("transitions", len(model.transitions), active_limits.max_transitions),
        ("dependencies", len(model.dependencies), active_limits.max_dependencies),
    )
    for label, count, cap in limit_checks:
        if count > cap:
            issues.append(
                StateValidationIssue(
                    "LIMIT_EXCEEDED",
                    ValidationIssueSeverity.ERROR,
                    "state_model",
                    model.model_id,
                    f"{label} count ({count}) exceeds limit ({cap}).",
                )
            )

    entity_by_name = {}
    seen_entity_ids: set[str] = set()
    for ent in model.entities:
        if ent.entity_id in seen_entity_ids or ent.name in entity_by_name:
            issues.append(
                StateValidationIssue(
                    "DUPLICATE_ID",
                    ValidationIssueSeverity.ERROR,
                    "entity",
                    ent.entity_id,
                    f"Duplicate entity id {ent.entity_id!r} or name {ent.name!r}.",
                )
            )
        seen_entity_ids.add(ent.entity_id)
        entity_by_name[ent.name] = ent
        for ref in ent.source_claims:
            _record_authority_issue(ref, "entity", ent.entity_id, issues)
            if spec is not None:
                _validate_claim_ref_against_spec(ref, "entity", ent.entity_id, spec, issues)

    var_by_id: dict[str, StateVariable] = {}
    for var in model.variables:
        if var.var_id in var_by_id:
            issues.append(
                StateValidationIssue(
                    "DUPLICATE_ID",
                    ValidationIssueSeverity.ERROR,
                    "variable",
                    var.var_id,
                    f"Duplicate variable id {var.var_id!r}.",
                )
            )
        var_by_id[var.var_id] = var
        if var.entity_name not in entity_by_name:
            issues.append(
                StateValidationIssue(
                    "UNKNOWN_ENTITY",
                    ValidationIssueSeverity.ERROR,
                    "variable",
                    var.var_id,
                    f"Variable {var.var_id!r} references unknown entity {var.entity_name!r}.",
                )
            )
        for ref in var.source_claims:
            _record_authority_issue(ref, "variable", var.var_id, issues)
            if spec is not None:
                _validate_claim_ref_against_spec(ref, "variable", var.var_id, spec, issues)

    transition_by_id: dict[str, StateTransition] = {}
    for tr in model.transitions:
        if tr.transition_id in transition_by_id:
            issues.append(
                StateValidationIssue(
                    "DUPLICATE_ID",
                    ValidationIssueSeverity.ERROR,
                    "transition",
                    tr.transition_id,
                    f"Duplicate transition id {tr.transition_id!r}.",
                )
            )
        transition_by_id[tr.transition_id] = tr
        if tr.entity_name is None:
            issues.append(
                StateValidationIssue(
                    "NON_AUTHORITATIVE_ELEMENT",
                    ValidationIssueSeverity.INFO,
                    "transition",
                    tr.transition_id,
                    f"Transition {tr.transition_id!r} has no confirmed target StateEntity.",
                )
            )
        elif tr.entity_name not in entity_by_name:
            issues.append(
                StateValidationIssue(
                    "UNKNOWN_ENTITY",
                    ValidationIssueSeverity.ERROR,
                    "transition",
                    tr.transition_id,
                    f"Transition {tr.transition_id!r} references unknown entity {tr.entity_name!r}.",
                )
            )

        if tr.actor_claim is not None:
            _record_authority_issue(tr.actor_claim, "transition_actor", tr.transition_id, issues)
            if spec is not None:
                _validate_claim_ref_against_spec(
                    tr.actor_claim, "transition_actor", tr.transition_id, spec, issues
                )

        _record_authority_issue(tr.action_claim, "transition", tr.transition_id, issues)
        if spec is not None:
            _validate_claim_ref_against_spec(
                tr.action_claim, "transition", tr.transition_id, spec, issues
            )

        seen_cond_ids: set[str] = set()
        for cond in (*tr.preconditions, *tr.postconditions):
            if cond.condition_id in seen_cond_ids:
                issues.append(
                    StateValidationIssue(
                        "DUPLICATE_ID",
                        ValidationIssueSeverity.ERROR,
                        "condition",
                        cond.condition_id,
                        f"Duplicate condition id {cond.condition_id!r} in {tr.transition_id!r}.",
                    )
                )
            seen_cond_ids.add(cond.condition_id)
            try:
                freeze_json_value(
                    cond.expected_value,
                    max_depth=active_limits.max_json_depth,
                    max_collection_size=active_limits.max_json_collection_size,
                )
            except ValueError as exc:
                issues.append(
                    StateValidationIssue(
                        "LIMIT_EXCEEDED",
                        ValidationIssueSeverity.ERROR,
                        "condition",
                        cond.condition_id,
                        str(exc),
                    )
                )
            _validate_condition(cond, var_by_id, issues)
            _record_authority_issue(cond.source_claim, "condition", cond.condition_id, issues)
            if spec is not None:
                _validate_claim_ref_against_spec(
                    cond.source_claim, "condition", cond.condition_id, spec, issues
                )

        seen_mut_ids: set[str] = set()
        for mut in tr.mutations:
            if mut.mutation_id in seen_mut_ids:
                issues.append(
                    StateValidationIssue(
                        "DUPLICATE_ID",
                        ValidationIssueSeverity.ERROR,
                        "mutation",
                        mut.mutation_id,
                        f"Duplicate mutation id {mut.mutation_id!r} in {tr.transition_id!r}.",
                    )
                )
            seen_mut_ids.add(mut.mutation_id)
            _validate_mutation(mut, var_by_id, issues)
            _record_authority_issue(mut.source_claim, "mutation", mut.mutation_id, issues)
            if spec is not None:
                _validate_claim_ref_against_spec(
                    mut.source_claim, "mutation", mut.mutation_id, spec, issues
                )

        if tr.lifecycle_effect is not None:
            le = tr.lifecycle_effect
            if le.entity_name not in entity_by_name:
                issues.append(
                    StateValidationIssue(
                        "UNKNOWN_ENTITY",
                        ValidationIssueSeverity.ERROR,
                        "lifecycle_effect",
                        tr.transition_id,
                        f"Lifecycle effect references unknown entity {le.entity_name!r}.",
                    )
                )
            if le.id_var_id is not None:
                id_var = var_by_id.get(le.id_var_id)
                if id_var is None:
                    issues.append(
                        StateValidationIssue(
                            "UNKNOWN_VARIABLE",
                            ValidationIssueSeverity.ERROR,
                            "lifecycle_effect",
                            tr.transition_id,
                            f"Lifecycle id_var_id {le.id_var_id!r} does not exist.",
                        )
                    )
                elif id_var.var_type is not StateVarType.IDENTIFIER:
                    issues.append(
                        StateValidationIssue(
                            "TYPE_INCOMPATIBLE",
                            ValidationIssueSeverity.ERROR,
                            "lifecycle_effect",
                            tr.transition_id,
                            f"Lifecycle id_var_id {le.id_var_id!r} must have type IDENTIFIER.",
                        )
                    )
            _record_authority_issue(le.source_claim, "lifecycle_effect", tr.transition_id, issues)
            if spec is not None:
                _validate_claim_ref_against_spec(
                    le.source_claim, "lifecycle_effect", tr.transition_id, spec, issues
                )

        for st_spec in tr.expected_statuses:
            _record_authority_issue(
                st_spec.source_claim, "expected_status", tr.transition_id, issues
            )
            if spec is not None:
                _validate_claim_ref_against_spec(
                    st_spec.source_claim, "expected_status", tr.transition_id, spec, issues
                )

        for obs in tr.expected_observations:
            try:
                freeze_json_value(
                    obs.expected,
                    max_depth=active_limits.max_json_depth,
                    max_collection_size=active_limits.max_json_collection_size,
                )
            except ValueError as exc:
                issues.append(
                    StateValidationIssue(
                        "LIMIT_EXCEEDED",
                        ValidationIssueSeverity.ERROR,
                        "observation",
                        tr.transition_id,
                        str(exc),
                    )
                )
            if obs.source_claim is None:
                issues.append(
                    StateValidationIssue(
                        "NON_AUTHORITATIVE_ELEMENT",
                        ValidationIssueSeverity.INFO,
                        "observation",
                        tr.transition_id,
                        "ObservationExpectation has no ClaimSourceRef.",
                    )
                )
            else:
                _record_authority_issue(obs.source_claim, "observation", tr.transition_id, issues)
                if spec is not None:
                    _validate_claim_ref_against_spec(
                        obs.source_claim, "observation", tr.transition_id, spec, issues
                    )

        _check_transition_conflicts(tr, issues)

    seen_inv_ids: set[str] = set()
    for inv in model.invariants:
        if inv.invariant_id in seen_inv_ids:
            issues.append(
                StateValidationIssue(
                    "DUPLICATE_ID",
                    ValidationIssueSeverity.ERROR,
                    "invariant",
                    inv.invariant_id,
                    f"Duplicate invariant id {inv.invariant_id!r}.",
                )
            )
        seen_inv_ids.add(inv.invariant_id)
        _record_authority_issue(inv.source_claim, "invariant", inv.invariant_id, issues)
        if spec is not None:
            _validate_claim_ref_against_spec(
                inv.source_claim, "invariant", inv.invariant_id, spec, issues
            )
        if inv.condition is not None:
            _validate_condition(inv.condition, var_by_id, issues)
            _record_authority_issue(
                inv.condition.source_claim, "invariant_condition", inv.invariant_id, issues
            )
            if spec is not None:
                _validate_claim_ref_against_spec(
                    inv.condition.source_claim, "invariant_condition", inv.invariant_id, spec, issues
                )

    seen_dep_ids: set[str] = set()
    for dep in model.dependencies:
        if dep.dependency_id in seen_dep_ids:
            issues.append(
                StateValidationIssue(
                    "DUPLICATE_ID",
                    ValidationIssueSeverity.ERROR,
                    "dependency",
                    dep.dependency_id,
                    f"Duplicate dependency id {dep.dependency_id!r}.",
                )
            )
        seen_dep_ids.add(dep.dependency_id)
        if dep.producer_transition_id not in transition_by_id:
            issues.append(
                StateValidationIssue(
                    "UNKNOWN_TRANSITION",
                    ValidationIssueSeverity.ERROR,
                    "dependency",
                    dep.dependency_id,
                    f"Dependency references unknown producer transition {dep.producer_transition_id!r}.",
                )
            )
        if dep.consumer_transition_id not in transition_by_id:
            issues.append(
                StateValidationIssue(
                    "UNKNOWN_TRANSITION",
                    ValidationIssueSeverity.ERROR,
                    "dependency",
                    dep.dependency_id,
                    f"Dependency references unknown consumer transition {dep.consumer_transition_id!r}.",
                )
            )
        if dep.shared_var_id not in var_by_id:
            issues.append(
                StateValidationIssue(
                    "UNKNOWN_VARIABLE",
                    ValidationIssueSeverity.ERROR,
                    "dependency",
                    dep.dependency_id,
                    f"Dependency references unknown variable {dep.shared_var_id!r}.",
                )
            )
        for ref in dep.supporting_claims:
            _record_authority_issue(ref, "dependency", dep.dependency_id, issues)
            if spec is not None:
                _validate_claim_ref_against_spec(
                    ref, "dependency", dep.dependency_id, spec, issues
                )

    has_error = any(i.severity is ValidationIssueSeverity.ERROR for i in issues)
    has_non_auth = any(i.code == "NON_AUTHORITATIVE_ELEMENT" for i in issues)
    return StateModelValidationResult(
        is_valid=not has_error,
        is_fully_authoritative=(not has_error and not has_non_auth),
        issues=tuple(issues),
    )


def validate_invariant_interaction_pair(
    pair: InvariantInteractionPair,
    model: StateModel,
    spec: ExpectedBehaviourSpec | None = None,
) -> tuple[StateValidationIssue, ...]:
    """Validate an InvariantInteractionPair against a StateModel and optional M3 spec."""
    issues: list[StateValidationIssue] = []
    transition_ids = {t.transition_id for t in model.transitions}
    var_ids = {v.var_id for v in model.variables}
    inv_by_id = {inv.invariant_id: inv for inv in model.invariants}

    if pair.transition_a_id not in transition_ids:
        issues.append(
            StateValidationIssue(
                "UNKNOWN_TRANSITION",
                ValidationIssueSeverity.ERROR,
                "invariant_pair",
                pair.pair_id,
                f"InvariantInteractionPair references unknown transition {pair.transition_a_id!r}.",
            )
        )
    if pair.transition_b_id not in transition_ids:
        issues.append(
            StateValidationIssue(
                "UNKNOWN_TRANSITION",
                ValidationIssueSeverity.ERROR,
                "invariant_pair",
                pair.pair_id,
                f"InvariantInteractionPair references unknown transition {pair.transition_b_id!r}.",
            )
        )
    if pair.shared_var_id not in var_ids:
        issues.append(
            StateValidationIssue(
                "UNKNOWN_VARIABLE",
                ValidationIssueSeverity.ERROR,
                "invariant_pair",
                pair.pair_id,
                f"InvariantInteractionPair references unknown variable {pair.shared_var_id!r}.",
            )
        )
    inv = inv_by_id.get(pair.invariant_id)
    if inv is None:
        issues.append(
            StateValidationIssue(
                "UNKNOWN_INVARIANT",
                ValidationIssueSeverity.ERROR,
                "invariant_pair",
                pair.pair_id,
                f"InvariantInteractionPair references unknown invariant {pair.invariant_id!r}.",
            )
        )
    elif inv.condition is not None and inv.condition.var_id != pair.shared_var_id:
        issues.append(
            StateValidationIssue(
                "INVARIANT_VARIABLE_MISMATCH",
                ValidationIssueSeverity.ERROR,
                "invariant_pair",
                pair.pair_id,
                f"Invariant {pair.invariant_id!r} constrains {inv.condition.var_id!r}, "
                f"not {pair.shared_var_id!r}.",
            )
        )

    for ref in pair.supporting_claims:
        _record_authority_issue(ref, "invariant_pair", pair.pair_id, issues)
        if spec is not None:
            _validate_claim_ref_against_spec(
                ref, "invariant_pair", pair.pair_id, spec, issues
            )
    return tuple(issues)
