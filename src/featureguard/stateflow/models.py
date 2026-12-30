"""Immutable domain models for FeatureGuard StateFlow Intelligence (M6).

Entity-instance boundary (MVP):
- StateFlow models track one abstract entity instance per entity type per
  scenario unless an explicit identifier variable is propagated at runtime.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
import math
import re
from types import MappingProxyType

from featureguard.models import ExecutionTrace, TestSequence
from featureguard.oracle.models import AssertionKind
from featureguard.requirements.models import ProvenanceKind
from featureguard.runner.secrets import SecretReference
from featureguard.stateflow.config import StateFlowLimits


JsonScalar = str | int | float | bool | None
JsonValue = JsonScalar | tuple["JsonValue", ...] | Mapping[str, "JsonValue"]

_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_ATTESTABLE_CLAIM_REF_RE = re.compile(r"^(preconditions|constraints)\[(0|[1-9][0-9]*)\]$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_AUTHORITATIVE_PROVENANCES = frozenset({ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED})


def _require_non_empty_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value


def _require_non_negative_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer.")
    return value


def _require_tuple(name: str, value: object) -> None:
    if not isinstance(value, tuple):
        raise ValueError(f"{name} must be a tuple.")


def _freeze_str_mapping(name: str, value: object) -> Mapping[str, str]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be a mapping of string keys and string values.")
    copied: dict[str, str] = {}
    for k, v in value.items():
        if not isinstance(k, str) or not k.strip():
            raise ValueError(f"{name} keys must be non-empty strings.")
        if not isinstance(v, str):
            raise ValueError(f"{name} values must be strings.")
        copied[k] = v
    return MappingProxyType(copied)


def freeze_json_scalar(value: object) -> JsonScalar:
    """Validate and return an immutable JSON scalar (checking bool before int)."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("Non-finite float values (NaN/Inf) are not allowed.")
        return value
    if isinstance(value, str):
        return value
    raise ValueError(f"Unsupported JSON scalar type: {type(value).__name__}.")


def freeze_json_value(
    value: object,
    *,
    max_depth: int = StateFlowLimits().max_json_depth,
    max_collection_size: int = StateFlowLimits().max_json_collection_size,
    _depth: int = 0,
) -> JsonValue:
    """Recursively validate and freeze a JSON-compatible value into immutable containers."""
    if _depth > max_depth:
        raise ValueError(f"JSON value exceeds max_json_depth ({max_depth}).")
    if value is None or isinstance(value, (bool, int, float, str)):
        return freeze_json_scalar(value)
    if isinstance(value, (list, tuple)):
        if len(value) > max_collection_size:
            raise ValueError(
                f"JSON array size ({len(value)}) exceeds max_json_collection_size ({max_collection_size})."
            )
        return tuple(
            freeze_json_value(
                item,
                max_depth=max_depth,
                max_collection_size=max_collection_size,
                _depth=_depth + 1,
            )
            for item in value
        )
    if isinstance(value, Mapping):
        if len(value) > max_collection_size:
            raise ValueError(
                f"JSON object size ({len(value)}) exceeds max_json_collection_size ({max_collection_size})."
            )
        frozen: dict[str, JsonValue] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError(
                    f"JSON object keys must be strings, got {type(k).__name__}."
                )
            frozen[k] = freeze_json_value(
                v,
                max_depth=max_depth,
                max_collection_size=max_collection_size,
                _depth=_depth + 1,
            )
        return MappingProxyType(frozen)
    raise ValueError(f"Unsupported non-JSON value type: {type(value).__name__}.")


class StateVarType(StrEnum):
    """Supported static types for StateFlow variables."""

    INTEGER = "integer"
    STRING = "string"
    BOOLEAN = "boolean"
    ENUM = "enum"
    IDENTIFIER = "identifier"


class ComparisonOp(StrEnum):
    """Supported deterministic comparison operators for StateCondition."""

    EQ = "eq"
    NEQ = "neq"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    IN = "in"
    NOT_IN = "not_in"
    IS_PRESENT = "is_present"
    IS_ABSENT = "is_absent"


class MutationOp(StrEnum):
    """Supported scalar variable mutations (separate from entity lifecycle)."""

    SET = "set"
    INCREMENT = "increment"
    DECREMENT = "decrement"


class EntityLifecycleOp(StrEnum):
    """Entity creation or deletion lifecycle effects."""

    CREATE = "create"
    DELETE = "delete"


class DependencyKind(StrEnum):
    """Types of dependencies between StateTransitions."""

    DATA_PRODUCER_CONSUMER = "data_producer_consumer"
    PRECONDITION_STATE = "precondition_state"
    INVARIANT_COUPLED = "invariant_coupled"


class DependencyStrength(StrEnum):
    """Distinguishes static variable overlap from simulation-proven enabling."""

    STRUCTURAL_VARIABLE_LINK = "structural_variable_link"
    PROVEN_ENABLING = "proven_enabling"
    UNRESOLVED_RELATIONSHIP = "unresolved_relationship"


class InitialValueSourceKind(StrEnum):
    """Distinguishes requirement-defined initial values from fixtures and runtime observations."""

    REQUIREMENT_EXPLICIT = "requirement_explicit"
    SETUP_FIXTURE = "setup_fixture"
    RUNTIME_OBSERVED = "runtime_observed"


class BindingOrigin(StrEnum):
    """Origin of an HTTP ActionBinding."""

    USER_EXPLICIT = "user_explicit"
    CODE_INTEL_SUGGESTED = "code_intel_suggested"


class BindingApprovalStatus(StrEnum):
    """Explicit approval state required before authoritative scenario compilation."""

    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"


class ScenarioCategory(StrEnum):
    """Categories of stateful multi-step scenarios."""

    HAPPY_PATH = "happy_path"
    TRANSITION_PAIR = "transition_pair"
    REPEATED_ACTION = "repeated_action"
    INVALID_PRECONDITION = "invalid_precondition"
    BOUNDARY = "boundary"
    CROSS_FEATURE = "cross_feature"


class TriBool(StrEnum):
    """Three-valued deterministic precondition evaluation outcome."""

    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ClaimSourceRef:
    """Reference to an M3 requirement claim, provenance, and optional clarification ID."""

    requirement_id: str
    claim_ref: str
    provenance: ProvenanceKind
    clarification_id: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str("requirement_id", self.requirement_id)
        _require_non_empty_str("claim_ref", self.claim_ref)
        if not isinstance(self.provenance, ProvenanceKind):
            raise ValueError("provenance must be a ProvenanceKind.")
        if self.clarification_id is not None:
            if self.provenance is not ProvenanceKind.CLARIFIED:
                raise ValueError(
                    "clarification_id may only be set when provenance is ProvenanceKind.CLARIFIED."
                )
            _require_non_empty_str("clarification_id", self.clarification_id)


@dataclass(frozen=True)
class StateCondition:
    """Typed precondition, postcondition, or invariant predicate with provenance."""

    condition_id: str
    var_id: str
    operator: ComparisonOp
    expected_value: JsonValue
    source_claim: ClaimSourceRef

    def __post_init__(self) -> None:
        _require_non_empty_str("condition_id", self.condition_id)
        _require_non_empty_str("var_id", self.var_id)
        if not isinstance(self.operator, ComparisonOp):
            raise ValueError("operator must be a ComparisonOp.")
        object.__setattr__(self, "expected_value", freeze_json_value(self.expected_value))
        if not isinstance(self.source_claim, ClaimSourceRef):
            raise ValueError("source_claim must be a ClaimSourceRef.")


@dataclass(frozen=True)
class StateMutation:
    """Typed scalar state mutation with individual claim provenance."""

    mutation_id: str
    var_id: str
    operation: MutationOp
    source_claim: ClaimSourceRef
    operand: JsonScalar = None

    def __post_init__(self) -> None:
        _require_non_empty_str("mutation_id", self.mutation_id)
        _require_non_empty_str("var_id", self.var_id)
        if not isinstance(self.operation, MutationOp):
            raise ValueError("operation must be a MutationOp.")
        if not isinstance(self.source_claim, ClaimSourceRef):
            raise ValueError("source_claim must be a ClaimSourceRef.")
        object.__setattr__(self, "operand", freeze_json_scalar(self.operand))


@dataclass(frozen=True)
class EntityLifecycleEffect:
    """Entity creation or deletion effect separated from scalar StateMutation."""

    entity_name: str
    operation: EntityLifecycleOp
    source_claim: ClaimSourceRef
    id_var_id: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str("entity_name", self.entity_name)
        if not isinstance(self.operation, EntityLifecycleOp):
            raise ValueError("operation must be an EntityLifecycleOp.")
        if not isinstance(self.source_claim, ClaimSourceRef):
            raise ValueError("source_claim must be a ClaimSourceRef.")
        if self.id_var_id is not None:
            _require_non_empty_str("id_var_id", self.id_var_id)


@dataclass(frozen=True)
class ExpectedStatusSpec:
    """Authoritative or inferred expected HTTP status linked to an M3 claim."""

    status_code: int
    source_claim: ClaimSourceRef

    def __post_init__(self) -> None:
        if (
            isinstance(self.status_code, bool)
            or not isinstance(self.status_code, int)
            or not (100 <= self.status_code <= 599)
        ):
            raise ValueError("status_code must be an integer in [100, 599].")
        if not isinstance(self.source_claim, ClaimSourceRef):
            raise ValueError("source_claim must be a ClaimSourceRef.")


@dataclass(frozen=True)
class ObservationExpectation:
    """Typed assertion expectation mapping to M4 AssertionKind with optional claim provenance."""

    kind: AssertionKind
    source_claim: ClaimSourceRef | None = None
    json_path: str | None = None
    var_name: str | None = None
    expected: JsonValue = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, AssertionKind):
            raise ValueError("kind must be an AssertionKind.")
        if self.source_claim is not None and not isinstance(self.source_claim, ClaimSourceRef):
            raise ValueError("source_claim must be a ClaimSourceRef or None.")
        if self.json_path is not None:
            _require_non_empty_str("json_path", self.json_path)
        if self.var_name is not None:
            _require_non_empty_str("var_name", self.var_name)
        object.__setattr__(self, "expected", freeze_json_value(self.expected))


@dataclass(frozen=True)
class StateEntity:
    """Domain entity derived from requirements (one tracked instance per scenario in MVP)."""

    entity_id: str
    name: str
    source_claims: tuple[ClaimSourceRef, ...]

    def __post_init__(self) -> None:
        _require_non_empty_str("entity_id", self.entity_id)
        _require_non_empty_str("name", self.name)
        _require_tuple("source_claims", self.source_claims)


@dataclass(frozen=True)
class StateVariable:
    """Typed state variable owned by an entity."""

    var_id: str
    entity_name: str
    name: str
    var_type: StateVarType
    source_claims: tuple[ClaimSourceRef, ...]
    allowed_values: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("var_id", self.var_id)
        _require_non_empty_str("entity_name", self.entity_name)
        _require_non_empty_str("name", self.name)
        if not isinstance(self.var_type, StateVarType):
            raise ValueError("var_type must be a StateVarType.")
        _require_tuple("source_claims", self.source_claims)
        _require_tuple("allowed_values", self.allowed_values)
        for val in self.allowed_values:
            _require_non_empty_str("allowed_values entry", val)
        if self.var_type is StateVarType.ENUM and not self.allowed_values:
            raise ValueError("ENUM StateVariable requires non-empty allowed_values.")


@dataclass(frozen=True)
class ConstraintAttestation:
    """Reviewer-attested precondition or constraint bound to an exact HTTP request hash (M27)."""

    claim_ref: str
    source_claim: ClaimSourceRef
    request_sha256: str
    rationale: str = ""
    claim_text: str = ""
    request_summary: Mapping[str, JsonValue] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        _require_non_empty_str("claim_ref", self.claim_ref)
        if _ATTESTABLE_CLAIM_REF_RE.fullmatch(self.claim_ref) is None:
            raise ValueError(
                f"Invalid attestation claim_ref {self.claim_ref!r}: "
                "only 'preconditions[i]' and 'constraints[i]' may be attested."
            )
        if not isinstance(self.source_claim, ClaimSourceRef):
            raise ValueError("source_claim must be a ClaimSourceRef.")
        if self.source_claim.claim_ref != self.claim_ref:
            raise ValueError(
                f"source_claim.claim_ref {self.source_claim.claim_ref!r} "
                f"does not match claim_ref {self.claim_ref!r}."
            )
        if self.source_claim.provenance not in _AUTHORITATIVE_PROVENANCES:
            raise ValueError(
                "Only authoritative (explicit or clarified) claims may be attested."
            )
        if not isinstance(self.request_sha256, str) or _SHA256_HEX_RE.fullmatch(self.request_sha256) is None:
            raise ValueError("request_sha256 must be a 64-character lowercase hex SHA-256.")
        if not isinstance(self.rationale, str):
            raise ValueError("rationale must be a string.")
        if not isinstance(self.claim_text, str):
            raise ValueError("claim_text must be a string.")
        if not isinstance(self.request_summary, Mapping):
            raise ValueError("request_summary must be a Mapping.")
        frozen_summary = {str(k): freeze_json_value(v) for k, v in self.request_summary.items()}
        object.__setattr__(self, "request_summary", MappingProxyType(frozen_summary))


@dataclass(frozen=True)
class StateTransition:
    """Requirement-backed state transition with per-element provenance."""

    transition_id: str
    name: str
    entity_name: str | None
    action_claim: ClaimSourceRef
    actor_claim: ClaimSourceRef | None = None
    actor_label: str | None = None
    preconditions: tuple[StateCondition, ...] = ()
    mutations: tuple[StateMutation, ...] = ()
    lifecycle_effect: EntityLifecycleEffect | None = None
    postconditions: tuple[StateCondition, ...] = ()
    expected_statuses: tuple[ExpectedStatusSpec, ...] = ()
    expected_observations: tuple[ObservationExpectation, ...] = ()
    unspecified_details: tuple[str, ...] = ()
    constraint_attestations: tuple[ConstraintAttestation, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("transition_id", self.transition_id)
        _require_non_empty_str("name", self.name)
        if self.entity_name is not None:
            _require_non_empty_str("entity_name", self.entity_name)
        if not isinstance(self.action_claim, ClaimSourceRef):
            raise ValueError("action_claim must be a ClaimSourceRef.")
        if self.actor_claim is not None and not isinstance(self.actor_claim, ClaimSourceRef):
            raise ValueError("actor_claim must be a ClaimSourceRef or None.")
        if self.actor_label is not None:
            _require_non_empty_str("actor_label", self.actor_label)
        _require_tuple("preconditions", self.preconditions)
        _require_tuple("mutations", self.mutations)
        if self.lifecycle_effect is not None and not isinstance(
            self.lifecycle_effect, EntityLifecycleEffect
        ):
            raise ValueError("lifecycle_effect must be an EntityLifecycleEffect or None.")
        _require_tuple("postconditions", self.postconditions)
        _require_tuple("expected_statuses", self.expected_statuses)
        _require_tuple("expected_observations", self.expected_observations)
        _require_tuple("unspecified_details", self.unspecified_details)
        _require_tuple("constraint_attestations", self.constraint_attestations)
        seen_att: set[str] = set()
        for att in self.constraint_attestations:
            if not isinstance(att, ConstraintAttestation):
                raise ValueError("constraint_attestations entries must be ConstraintAttestation.")
            if att.claim_ref in seen_att:
                raise ValueError(f"Duplicate constraint_attestation for {att.claim_ref!r}.")
            seen_att.add(att.claim_ref)


@dataclass(frozen=True)
class StateInvariant:
    """Requirement-derived state invariant."""

    invariant_id: str
    description: str
    source_claim: ClaimSourceRef
    condition: StateCondition | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str("invariant_id", self.invariant_id)
        _require_non_empty_str("description", self.description)
        if not isinstance(self.source_claim, ClaimSourceRef):
            raise ValueError("source_claim must be a ClaimSourceRef.")
        if self.condition is not None and not isinstance(self.condition, StateCondition):
            raise ValueError("condition must be a StateCondition or None.")


@dataclass(frozen=True)
class FeatureDependency:
    """Directed or coupled dependency between two StateTransitions."""

    dependency_id: str
    producer_transition_id: str
    consumer_transition_id: str
    shared_var_id: str
    kind: DependencyKind
    supporting_claims: tuple[ClaimSourceRef, ...]

    def __post_init__(self) -> None:
        _require_non_empty_str("dependency_id", self.dependency_id)
        _require_non_empty_str("producer_transition_id", self.producer_transition_id)
        _require_non_empty_str("consumer_transition_id", self.consumer_transition_id)
        _require_non_empty_str("shared_var_id", self.shared_var_id)
        if not isinstance(self.kind, DependencyKind):
            raise ValueError("kind must be a DependencyKind.")
        _require_tuple("supporting_claims", self.supporting_claims)


@dataclass(frozen=True)
class TypedDependencyEdge:
    """Wrapper pairing an unchanged FeatureDependency with its DependencyStrength."""

    dependency: FeatureDependency
    strength: DependencyStrength

    def __post_init__(self) -> None:
        if not isinstance(self.dependency, FeatureDependency):
            raise ValueError("dependency must be a FeatureDependency.")
        if not isinstance(self.strength, DependencyStrength):
            raise ValueError("strength must be a DependencyStrength.")


@dataclass(frozen=True)
class InvariantInteractionPair:
    """Symmetric interaction between two transitions mutating a shared invariant-constrained variable."""

    pair_id: str
    transition_a_id: str
    transition_b_id: str
    shared_var_id: str
    invariant_id: str
    supporting_claims: tuple[ClaimSourceRef, ...]

    def __post_init__(self) -> None:
        _require_non_empty_str("pair_id", self.pair_id)
        _require_non_empty_str("transition_a_id", self.transition_a_id)
        _require_non_empty_str("transition_b_id", self.transition_b_id)
        if self.transition_a_id > self.transition_b_id:
            raise ValueError(
                "InvariantInteractionPair must enforce symmetric ordering: transition_a_id <= transition_b_id."
            )
        _require_non_empty_str("shared_var_id", self.shared_var_id)
        _require_non_empty_str("invariant_id", self.invariant_id)
        _require_tuple("supporting_claims", self.supporting_claims)
        if not self.supporting_claims:
            raise ValueError("supporting_claims must be non-empty.")


@dataclass(frozen=True)
class StateModel:
    """Complete requirement-derived state model for a validated ExpectedBehaviourSpec."""

    model_id: str
    spec_id: str
    entities: tuple[StateEntity, ...] = ()
    variables: tuple[StateVariable, ...] = ()
    transitions: tuple[StateTransition, ...] = ()
    invariants: tuple[StateInvariant, ...] = ()
    dependencies: tuple[FeatureDependency, ...] = ()
    unresolved_gaps: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("model_id", self.model_id)
        _require_non_empty_str("spec_id", self.spec_id)
        _require_tuple("entities", self.entities)
        _require_tuple("variables", self.variables)
        _require_tuple("transitions", self.transitions)
        _require_tuple("invariants", self.invariants)
        _require_tuple("dependencies", self.dependencies)
        _require_tuple("unresolved_gaps", self.unresolved_gaps)


@dataclass(frozen=True)
class InitialValueSpec:
    """Explicitly sourced initial state value (never a silent default or runtime guess)."""

    var_id: str
    value: JsonScalar
    source_kind: InitialValueSourceKind
    source_claim: ClaimSourceRef | None = None
    fixture_id: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str("var_id", self.var_id)
        object.__setattr__(self, "value", freeze_json_scalar(self.value))
        if not isinstance(self.source_kind, InitialValueSourceKind):
            raise ValueError("source_kind must be an InitialValueSourceKind.")
        if self.source_kind is InitialValueSourceKind.RUNTIME_OBSERVED:
            raise ValueError(
                "RUNTIME_OBSERVED values cannot be promoted directly to authoritative InitialValueSpec."
            )
        if self.source_kind is InitialValueSourceKind.REQUIREMENT_EXPLICIT:
            if not isinstance(self.source_claim, ClaimSourceRef):
                raise ValueError("REQUIREMENT_EXPLICIT initial value requires source_claim.")
        elif self.source_kind is InitialValueSourceKind.SETUP_FIXTURE:
            _require_non_empty_str("fixture_id", self.fixture_id)


@dataclass(frozen=True)
class SetupStepBinding:
    """Concrete HTTP setup or observation step for InitialStateSetup or post-action check."""

    setup_step_id: str
    method: str
    path: str
    headers: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    body: JsonValue = None
    extract_vars: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    verification_checks: tuple[ObservationExpectation, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("setup_step_id", self.setup_step_id)
        norm_method = _require_non_empty_str("method", self.method).upper()
        if norm_method not in _ALLOWED_HTTP_METHODS:
            raise ValueError(f"Unsupported HTTP method {self.method!r}.")
        object.__setattr__(self, "method", norm_method)
        _require_non_empty_str("path", self.path)
        object.__setattr__(self, "headers", _freeze_str_mapping("headers", self.headers))
        object.__setattr__(self, "body", freeze_json_value(self.body))
        object.__setattr__(
            self, "extract_vars", _freeze_str_mapping("extract_vars", self.extract_vars)
        )
        _require_tuple("verification_checks", self.verification_checks)


@dataclass(frozen=True)
class InitialStateSetup:
    """Explicit initial-state values, setup steps, and runtime initial-state observations."""

    setup_id: str
    initial_values: tuple[InitialValueSpec, ...] = ()
    setup_steps: tuple[SetupStepBinding, ...] = ()
    observe_steps: tuple[SetupStepBinding, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("setup_id", self.setup_id)
        _require_tuple("initial_values", self.initial_values)
        _require_tuple("setup_steps", self.setup_steps)
        _require_tuple("observe_steps", self.observe_steps)


@dataclass(frozen=True)
class ActionBinding:
    """HTTP request template binding for a StateTransition (never defines expectations).

    Defaults safely to ``CODE_INTEL_SUGGESTED`` and ``PENDING_APPROVAL``.
    """

    transition_id: str
    method: str
    path_template: str
    query_params: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    headers: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    body_template: JsonValue = None
    extract_vars: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    state_observe_step: SetupStepBinding | None = None
    origin: BindingOrigin = BindingOrigin.CODE_INTEL_SUGGESTED
    approval_status: BindingApprovalStatus = BindingApprovalStatus.PENDING_APPROVAL
    env_refs: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    non_secret_env_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("transition_id", self.transition_id)
        norm_method = _require_non_empty_str("method", self.method).upper()
        if norm_method not in _ALLOWED_HTTP_METHODS:
            raise ValueError(f"Unsupported HTTP method {self.method!r}.")
        object.__setattr__(self, "method", norm_method)
        _require_non_empty_str("path_template", self.path_template)
        object.__setattr__(
            self, "query_params", _freeze_str_mapping("query_params", self.query_params)
        )
        object.__setattr__(self, "headers", _freeze_str_mapping("headers", self.headers))
        object.__setattr__(self, "body_template", freeze_json_value(self.body_template))
        object.__setattr__(
            self, "extract_vars", _freeze_str_mapping("extract_vars", self.extract_vars)
        )
        if self.state_observe_step is not None and not isinstance(
            self.state_observe_step, SetupStepBinding
        ):
            raise ValueError("state_observe_step must be a SetupStepBinding or None.")
        if not isinstance(self.origin, BindingOrigin):
            raise ValueError("origin must be a BindingOrigin.")
        if not isinstance(self.approval_status, BindingApprovalStatus):
            raise ValueError("approval_status must be a BindingApprovalStatus.")
        frozen_env_refs = _freeze_str_mapping("env_refs", self.env_refs)
        for env_key, env_ref in frozen_env_refs.items():
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", env_key):
                raise ValueError(
                    f"Invalid env_refs logical placeholder name {env_key!r}."
                )
            SecretReference.parse(env_ref)
        object.__setattr__(self, "env_refs", frozen_env_refs)
        if not isinstance(self.non_secret_env_refs, (tuple, list)):
            raise ValueError("non_secret_env_refs must be a tuple or list of strings.")
        norm_non_secret: list[str] = []
        for item in self.non_secret_env_refs:
            cleaned_item = _require_non_empty_str("non_secret_env_refs item", item)
            if cleaned_item not in frozen_env_refs and not cleaned_item.startswith("env:"):
                raise ValueError(
                    f"non_secret_env_refs entry {cleaned_item!r} must be a key in env_refs or an 'env:' reference."
                )
            if cleaned_item.startswith("env:"):
                SecretReference.parse(cleaned_item, is_secret=False)
            norm_non_secret.append(cleaned_item)
        object.__setattr__(self, "non_secret_env_refs", tuple(norm_non_secret))


@dataclass(frozen=True)
class CandidateScenario:
    """Unvalidated candidate sequence of transition IDs."""

    scenario_id: str
    transition_ids: tuple[str, ...]
    category: ScenarioCategory
    source_label: str = "deterministic"
    notes: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str("scenario_id", self.scenario_id)
        _require_tuple("transition_ids", self.transition_ids)
        if not self.transition_ids:
            raise ValueError("transition_ids must be non-empty.")
        for tid in self.transition_ids:
            _require_non_empty_str("transition_id", tid)
        if not isinstance(self.category, ScenarioCategory):
            raise ValueError("category must be a ScenarioCategory.")
        _require_non_empty_str("source_label", self.source_label)
        if not isinstance(self.notes, str):
            raise ValueError("notes must be a string.")


@dataclass(frozen=True)
class ScenarioStep:
    """Single validated step in a stateful scenario."""

    step_index: int
    transition_id: str
    precondition_eval: TriBool
    expected_checks: tuple[ObservationExpectation, ...] = ()
    authoritative: bool = False

    def __post_init__(self) -> None:
        _require_non_negative_int("step_index", self.step_index)
        _require_non_empty_str("transition_id", self.transition_id)
        if not isinstance(self.precondition_eval, TriBool):
            raise ValueError("precondition_eval must be a TriBool.")
        _require_tuple("expected_checks", self.expected_checks)
        if not isinstance(self.authoritative, bool):
            raise ValueError("authoritative must be a boolean.")


@dataclass(frozen=True)
class ValidatedScenario:
    """Deterministically validated scenario ready for compilation."""

    scenario_id: str
    steps: tuple[ScenarioStep, ...]
    category: ScenarioCategory
    authoritative: bool
    priority: int
    covered_transition_ids: tuple[str, ...] = ()
    covered_dependency_ids: tuple[str, ...] = ()
    uncovered_reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("scenario_id", self.scenario_id)
        _require_tuple("steps", self.steps)
        if not self.steps:
            raise ValueError("ValidatedScenario.steps must be non-empty.")
        if not isinstance(self.category, ScenarioCategory):
            raise ValueError("category must be a ScenarioCategory.")
        if not isinstance(self.authoritative, bool):
            raise ValueError("authoritative must be a boolean.")
        _require_non_negative_int("priority", self.priority)
        _require_tuple("covered_transition_ids", self.covered_transition_ids)
        _require_tuple("covered_dependency_ids", self.covered_dependency_ids)
        _require_tuple("uncovered_reasons", self.uncovered_reasons)


@dataclass(frozen=True)
class DiagnosticScenarioTrace:
    """Execution trace for a non-authoritative diagnostic scenario (never an Oracle verdict)."""

    scenario_id: str
    sequence: TestSequence
    trace: ExecutionTrace
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("scenario_id", self.scenario_id)
        if not isinstance(self.sequence, TestSequence):
            raise ValueError("sequence must be a TestSequence.")
        if not isinstance(self.trace, ExecutionTrace):
            raise ValueError("trace must be an ExecutionTrace.")
        _require_tuple("notes", self.notes)
