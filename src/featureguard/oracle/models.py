"""Domain models for FeatureGuard's Independent Oracle (M4)."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import math
import re
from types import MappingProxyType
from typing import Any

from featureguard.requirements.models import (
    EvaluabilityKind,
    ProvenanceKind,
    RequirementStatus,
)


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _require_non_empty_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value


def _require_non_negative_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer.")
    return value


def _freeze_value(value: Any) -> Any:
    """Recursively convert mutable dict/list/set containers into immutable equivalents."""
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(_freeze_value(item) for item in value)
    return value


def _contains_redacted_sentinel(value: Any) -> bool:
    if value == "<REDACTED>":
        return True
    if isinstance(value, Mapping):
        return any(_contains_redacted_sentinel(v) for v in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_contains_redacted_sentinel(item) for item in value)
    return False


def _require_tuple(name: str, value: object) -> None:
    if not isinstance(value, tuple):
        raise ValueError(f"{name} must be a tuple.")


class OracleVerdictKind(StrEnum):
    """Technical verification verdict produced by the Independent Oracle."""

    PASS = "pass"
    FAIL = "fail"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    BLOCKED_BY_SPEC = "blocked_by_spec"
    NOT_EVALUABLE = "not_evaluable"


class ImplementationStatus(StrEnum):
    """User-facing implementation status derived from verification verdicts."""

    IMPLEMENTED = "implemented"
    PARTIALLY_IMPLEMENTED = "partially_implemented"
    MISSING = "missing"
    UNVERIFIED = "unverified"


class AssertionKind(StrEnum):
    """Supported deterministic runtime assertion kinds in M4."""

    HTTP_STATUS = "http_status"
    JSON_FIELD_EXISTS = "json_field_exists"
    JSON_FIELD_EQUALS = "json_field_equals"
    JSON_FIELD_NOT_EQUALS = "json_field_not_equals"
    JSON_FIELD_NOT_EMPTY = "json_field_not_empty"
    JSON_FIELD_TYPE = "json_field_type"
    NUMERIC_COMPARE = "numeric_compare"
    LIST_LENGTH = "list_length"
    BODY_CONTAINS = "body_contains"
    EXTRACTED_VAR_EXISTS = "extracted_var_exists"
    RESPONSE_HEADER_EQUALS = "response_header_equals"
    STATE_DELTA_CHECK = "state_delta_check"


_ALLOWED_JSON_TYPES = frozenset(
    {"string", "integer", "number", "boolean", "array", "object", "null"}
)
_NUMERIC_OPS = frozenset({"gt", "gte", "lt", "lte"})
_LENGTH_OPS = frozenset({"eq", "gt", "gte", "lt", "lte"})
_DELTA_OPS = frozenset({"changed", "unchanged", "incremented", "decremented"})


@dataclass(frozen=True)
class EvaluationContext:
    """Optional run metadata passed into Oracle evaluation."""

    run_id: str | None = None

    def __post_init__(self) -> None:
        if self.run_id is not None:
            _require_non_empty_str("run_id", self.run_id)


@dataclass(frozen=True)
class SequenceStepScope:
    """Ordered setup and target step IDs within a single TestSequence."""

    sequence_id: str
    target_step_ids: tuple[str, ...]
    setup_step_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("sequence_id", self.sequence_id)
        if not isinstance(self.target_step_ids, tuple) or not self.target_step_ids:
            raise ValueError("target_step_ids must be a non-empty tuple of step IDs.")
        if not isinstance(self.setup_step_ids, tuple):
            raise ValueError("setup_step_ids must be a tuple of step IDs.")

        for step_id in self.setup_step_ids:
            _require_non_empty_str("setup_step_id", step_id)
        for step_id in self.target_step_ids:
            _require_non_empty_str("target_step_id", step_id)

        if len(set(self.setup_step_ids)) != len(self.setup_step_ids):
            raise ValueError("setup_step_ids must not contain duplicate step IDs.")
        if len(set(self.target_step_ids)) != len(self.target_step_ids):
            raise ValueError("target_step_ids must not contain duplicate step IDs.")

        overlap = set(self.setup_step_ids) & set(self.target_step_ids)
        if overlap:
            raise ValueError(
                f"Step IDs cannot be both setup and target in sequence {self.sequence_id!r}: "
                f"{sorted(overlap)}."
            )


@dataclass(frozen=True)
class OracleAssertion:
    """A single deterministic assertion bound to an authoritative claim or invariant."""

    assertion_id: str
    claim_ref: str
    sequence_id: str
    step_id: str
    kind: AssertionKind
    requirement_id: str | None = None
    invariant_id: str | None = None
    json_path: str | None = None
    var_name: str | None = None
    expected: Any = None
    description: str = ""
    header_name: str | None = None
    baseline_step_id: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str("assertion_id", self.assertion_id)
        _require_non_empty_str("claim_ref", self.claim_ref)
        _require_non_empty_str("sequence_id", self.sequence_id)
        _require_non_empty_str("step_id", self.step_id)
        if not isinstance(self.kind, AssertionKind):
            raise ValueError("kind must be an AssertionKind.")
        if self.requirement_id is not None:
            _require_non_empty_str("requirement_id", self.requirement_id)
        if self.invariant_id is not None:
            _require_non_empty_str("invariant_id", self.invariant_id)
        if not isinstance(self.description, str):
            raise ValueError("description must be a string.")

        object.__setattr__(self, "expected", _freeze_value(self.expected))

        if self.kind is AssertionKind.HTTP_STATUS:
            if (
                isinstance(self.expected, bool)
                or not isinstance(self.expected, int)
                or not (100 <= self.expected <= 599)
            ):
                raise ValueError(
                    "HTTP_STATUS assertion requires integer expected status in [100, 599]."
                )
            if (
                self.json_path is not None
                or self.var_name is not None
                or self.header_name is not None
                or self.baseline_step_id is not None
            ):
                raise ValueError(
                    "HTTP_STATUS assertion must not set json_path, var_name, header_name, or baseline_step_id."
                )
        elif self.kind in {AssertionKind.JSON_FIELD_EXISTS, AssertionKind.JSON_FIELD_NOT_EMPTY}:
            _require_non_empty_str("json_path", self.json_path)
            if (
                self.expected is not None
                or self.var_name is not None
                or self.header_name is not None
                or self.baseline_step_id is not None
            ):
                raise ValueError(
                    f"{self.kind.value} must not set expected, var_name, header_name, or baseline_step_id."
                )
        elif self.kind in {AssertionKind.JSON_FIELD_EQUALS, AssertionKind.JSON_FIELD_NOT_EQUALS}:
            _require_non_empty_str("json_path", self.json_path)
            if (
                self.var_name is not None
                or self.header_name is not None
                or self.baseline_step_id is not None
            ):
                raise ValueError(
                    f"{self.kind.value} must not set var_name, header_name, or baseline_step_id."
                )
            if _contains_redacted_sentinel(self.expected):
                raise ValueError(
                    f"{self.kind.value} cannot use '<REDACTED>' as an expected literal."
                )
        elif self.kind is AssertionKind.JSON_FIELD_TYPE:
            _require_non_empty_str("json_path", self.json_path)
            if (
                self.var_name is not None
                or self.header_name is not None
                or self.baseline_step_id is not None
            ):
                raise ValueError(
                    "JSON_FIELD_TYPE must not set var_name, header_name, or baseline_step_id."
                )
            if not isinstance(self.expected, str) or self.expected not in _ALLOWED_JSON_TYPES:
                raise ValueError(
                    f"JSON_FIELD_TYPE expected must be one of {sorted(_ALLOWED_JSON_TYPES)}."
                )
        elif self.kind is AssertionKind.NUMERIC_COMPARE:
            _require_non_empty_str("json_path", self.json_path)
            if (
                self.var_name is not None
                or self.header_name is not None
                or self.baseline_step_id is not None
            ):
                raise ValueError(
                    "NUMERIC_COMPARE must not set var_name, header_name, or baseline_step_id."
                )
            if not isinstance(self.expected, Mapping) or set(self.expected.keys()) != {"op", "value"}:
                raise ValueError(
                    "NUMERIC_COMPARE expected must be a mapping with exact keys {'op', 'value'}."
                )
            op = self.expected.get("op")
            val = self.expected.get("value")
            if op not in _NUMERIC_OPS:
                raise ValueError(f"NUMERIC_COMPARE op must be one of {sorted(_NUMERIC_OPS)}.")
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                raise ValueError("NUMERIC_COMPARE value must be a finite int or float (not bool).")
        elif self.kind is AssertionKind.LIST_LENGTH:
            _require_non_empty_str("json_path", self.json_path)
            if (
                self.var_name is not None
                or self.header_name is not None
                or self.baseline_step_id is not None
            ):
                raise ValueError(
                    "LIST_LENGTH must not set var_name, header_name, or baseline_step_id."
                )
            if not isinstance(self.expected, Mapping) or set(self.expected.keys()) != {"op", "value"}:
                raise ValueError(
                    "LIST_LENGTH expected must be a mapping with exact keys {'op', 'value'}."
                )
            op = self.expected.get("op")
            val = self.expected.get("value")
            if op not in _LENGTH_OPS:
                raise ValueError(f"LIST_LENGTH op must be one of {sorted(_LENGTH_OPS)}.")
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError("LIST_LENGTH value must be a non-negative integer (not bool).")
        elif self.kind is AssertionKind.BODY_CONTAINS:
            _require_non_empty_str("expected", self.expected)
            if self.expected == "<REDACTED>":
                raise ValueError("BODY_CONTAINS cannot use '<REDACTED>' as an expected literal.")
            if (
                self.json_path is not None
                or self.var_name is not None
                or self.header_name is not None
                or self.baseline_step_id is not None
            ):
                raise ValueError(
                    "BODY_CONTAINS must not set json_path, var_name, header_name, or baseline_step_id."
                )
        elif self.kind is AssertionKind.EXTRACTED_VAR_EXISTS:
            _require_non_empty_str("var_name", self.var_name)
            if (
                self.json_path is not None
                or self.expected is not None
                or self.header_name is not None
                or self.baseline_step_id is not None
            ):
                raise ValueError(
                    "EXTRACTED_VAR_EXISTS must not set json_path, expected, header_name, or baseline_step_id."
                )
        elif self.kind is AssertionKind.RESPONSE_HEADER_EQUALS:
            _require_non_empty_str("header_name", self.header_name)
            _require_non_empty_str("expected", self.expected)
            if _contains_redacted_sentinel(self.expected):
                raise ValueError(
                    "RESPONSE_HEADER_EQUALS cannot use '<REDACTED>' as an expected literal."
                )
            if (
                self.json_path is not None
                or self.var_name is not None
                or self.baseline_step_id is not None
            ):
                raise ValueError(
                    "RESPONSE_HEADER_EQUALS must not set json_path, var_name, or baseline_step_id."
                )
        elif self.kind is AssertionKind.STATE_DELTA_CHECK:
            _require_non_empty_str("baseline_step_id", self.baseline_step_id)
            if self.baseline_step_id == self.step_id:
                raise ValueError("STATE_DELTA_CHECK baseline_step_id must differ from step_id.")
            if self.header_name is not None:
                raise ValueError("STATE_DELTA_CHECK must not set header_name.")
            if (self.json_path is not None) == (self.var_name is not None):
                raise ValueError(
                    "STATE_DELTA_CHECK requires exactly one of json_path or var_name."
                )
            if self.json_path is not None:
                _require_non_empty_str("json_path", self.json_path)
            if self.var_name is not None:
                _require_non_empty_str("var_name", self.var_name)
            if not isinstance(self.expected, Mapping) or set(self.expected.keys()) != {"op"}:
                raise ValueError(
                    "STATE_DELTA_CHECK expected must be a mapping with exact key {'op'}."
                )
            if self.expected.get("op") not in _DELTA_OPS:
                raise ValueError(f"STATE_DELTA_CHECK op must be one of {sorted(_DELTA_OPS)}.")


@dataclass(frozen=True)
class AttestedCondition:
    """Reviewer-attested precondition or constraint bound to an exact request hash (M27).

    Always displayed as 'confirmed by reviewer <reviewer_id>, not verified by SpecTrace'.
    Never counted as an executed Oracle assertion.
    """

    claim_ref: str
    requirement_id: str
    reviewer_id: str
    request_sha256: str
    claim_text: str = ""
    rationale: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str("claim_ref", self.claim_ref)
        _require_non_empty_str("requirement_id", self.requirement_id)
        _require_non_empty_str("reviewer_id", self.reviewer_id)
        _require_non_empty_str("request_sha256", self.request_sha256)
        if not isinstance(self.claim_text, str):
            raise ValueError("claim_text must be a string.")
        if not isinstance(self.rationale, str):
            raise ValueError("rationale must be a string.")


@dataclass(frozen=True)
class RequirementBinding:
    """Links an AtomicRequirement to sequence scopes, setup assertions, and target assertions."""

    requirement_id: str
    scopes: tuple[SequenceStepScope, ...]
    setup_assertions: tuple[OracleAssertion, ...] = ()
    target_assertions: tuple[OracleAssertion, ...] = ()
    non_evaluable_claim_refs: tuple[str, ...] = ()
    attested_conditions: tuple[AttestedCondition, ...] = ()
    require_precondition_coverage: bool = False

    def __post_init__(self) -> None:
        _require_non_empty_str("requirement_id", self.requirement_id)
        if not isinstance(self.scopes, tuple) or not self.scopes:
            raise ValueError("RequirementBinding.scopes must be a non-empty tuple.")
        if not isinstance(self.setup_assertions, tuple):
            raise ValueError("setup_assertions must be a tuple.")
        if not isinstance(self.target_assertions, tuple):
            raise ValueError("target_assertions must be a tuple.")
        if not isinstance(self.non_evaluable_claim_refs, tuple):
            raise ValueError("non_evaluable_claim_refs must be a tuple.")
        for ref in self.non_evaluable_claim_refs:
            _require_non_empty_str("non_evaluable_claim_ref", ref)
        if not isinstance(self.attested_conditions, tuple):
            raise ValueError("attested_conditions must be a tuple.")
        for att in self.attested_conditions:
            if not isinstance(att, AttestedCondition):
                raise ValueError("attested_conditions entries must be AttestedCondition.")
        if not isinstance(self.require_precondition_coverage, bool):
            raise ValueError("require_precondition_coverage must be a boolean.")


@dataclass(frozen=True)
class GlobalInvariantBinding:
    """Links a global Invariant to all sequences required to verify it."""

    invariant_id: str
    required_sequence_ids: tuple[str, ...]
    assertions: tuple[OracleAssertion, ...]

    def __post_init__(self) -> None:
        _require_non_empty_str("invariant_id", self.invariant_id)
        if not isinstance(self.required_sequence_ids, tuple) or not self.required_sequence_ids:
            raise ValueError("required_sequence_ids must be a non-empty tuple.")
        for seq_id in self.required_sequence_ids:
            _require_non_empty_str("required_sequence_id", seq_id)
        if len(set(self.required_sequence_ids)) != len(self.required_sequence_ids):
            raise ValueError("required_sequence_ids must not contain duplicates.")
        if not isinstance(self.assertions, tuple) or not self.assertions:
            raise ValueError("GlobalInvariantBinding.assertions must be a non-empty tuple.")


@dataclass(frozen=True)
class OracleMapping:
    """Root externalized traceability mapping between a spec and test sequences."""

    spec_id: str
    bindings: tuple[RequirementBinding, ...]
    global_invariant_bindings: tuple[GlobalInvariantBinding, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("spec_id", self.spec_id)
        if not isinstance(self.bindings, tuple):
            raise ValueError("bindings must be a tuple.")
        if not isinstance(self.global_invariant_bindings, tuple):
            raise ValueError("global_invariant_bindings must be a tuple.")


@dataclass(frozen=True)
class EvidenceCitation:
    """Bounded, already-redacted runtime evidence summary for one assertion."""

    sequence_id: str
    step_id: str | None = None
    status_code: int | None = None
    error: str | None = None
    aborted: bool = False
    detail: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str("sequence_id", self.sequence_id)
        if self.step_id is not None:
            _require_non_empty_str("step_id", self.step_id)
        if not isinstance(self.aborted, bool):
            raise ValueError("aborted must be a boolean.")
        if not isinstance(self.detail, str):
            raise ValueError("detail must be a string.")


@dataclass(frozen=True)
class AssertionResult:
    """Result of evaluating a single OracleAssertion against runtime observations."""

    assertion_id: str
    claim_ref: str
    verdict: OracleVerdictKind
    reason: str
    evidence: EvidenceCitation | None = None
    redacted_placeholder_observed: bool = False

    def __post_init__(self) -> None:
        _require_non_empty_str("assertion_id", self.assertion_id)
        _require_non_empty_str("claim_ref", self.claim_ref)
        if not isinstance(self.verdict, OracleVerdictKind):
            raise ValueError("verdict must be an OracleVerdictKind.")
        _require_non_empty_str("reason", self.reason)


@dataclass(frozen=True)
class InvariantVerificationResult:
    """Verification outcome for a requirement-scoped or global Invariant."""

    invariant_id: str
    requirement_id: str | None
    description: str
    provenance: ProvenanceKind
    evaluability: EvaluabilityKind
    evaluation_basis: str
    verdict: OracleVerdictKind
    assertion_results: tuple[AssertionResult, ...] = ()
    reason: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str("invariant_id", self.invariant_id)
        if self.requirement_id is not None:
            _require_non_empty_str("requirement_id", self.requirement_id)
        _require_non_empty_str("description", self.description)
        if not isinstance(self.provenance, ProvenanceKind):
            raise ValueError("provenance must be a ProvenanceKind.")
        if not isinstance(self.evaluability, EvaluabilityKind):
            raise ValueError("evaluability must be an EvaluabilityKind.")
        _require_non_empty_str("evaluation_basis", self.evaluation_basis)
        if not isinstance(self.verdict, OracleVerdictKind):
            raise ValueError("verdict must be an OracleVerdictKind.")
        _require_tuple("assertion_results", self.assertion_results)


@dataclass(frozen=True)
class RequirementVerificationResult:
    """Verification outcome and implementation status for a single AtomicRequirement."""

    requirement_id: str
    title: str
    spec_status: RequirementStatus
    verdict: OracleVerdictKind
    implementation_status: ImplementationStatus
    authoritative_claim_count: int
    non_authoritative_claim_count: int
    setup_assertion_results: tuple[AssertionResult, ...] = ()
    target_assertion_results: tuple[AssertionResult, ...] = ()
    invariant_results: tuple[InvariantVerificationResult, ...] = ()
    unmapped_authoritative_claims: tuple[str, ...] = ()
    summary: str = ""
    attested_conditions: tuple[AttestedCondition, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str("requirement_id", self.requirement_id)
        _require_non_empty_str("title", self.title)
        if not isinstance(self.spec_status, RequirementStatus):
            raise ValueError("spec_status must be a RequirementStatus.")
        if not isinstance(self.verdict, OracleVerdictKind):
            raise ValueError("verdict must be an OracleVerdictKind.")
        if not isinstance(self.implementation_status, ImplementationStatus):
            raise ValueError("implementation_status must be an ImplementationStatus.")
        _require_non_negative_int("authoritative_claim_count", self.authoritative_claim_count)
        _require_non_negative_int("non_authoritative_claim_count", self.non_authoritative_claim_count)
        _require_tuple("setup_assertion_results", self.setup_assertion_results)
        _require_tuple("target_assertion_results", self.target_assertion_results)
        _require_tuple("invariant_results", self.invariant_results)
        _require_tuple("unmapped_authoritative_claims", self.unmapped_authoritative_claims)
        _require_tuple("attested_conditions", self.attested_conditions)


@dataclass(frozen=True)
class VerificationReport:
    """Immutable final verification report produced by the Independent Oracle."""

    report_id: str
    spec_id: str
    original_text_sha256: str
    normalized_text_sha256: str
    run_id: str | None
    requirement_results: tuple[RequirementVerificationResult, ...]
    global_invariant_results: tuple[InvariantVerificationResult, ...]
    overall_verdict: OracleVerdictKind
    counts_by_verdict: Mapping[str, int]
    trace_sequence_ids: tuple[str, ...] = ()
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        _require_non_empty_str("report_id", self.report_id)
        _require_non_empty_str("spec_id", self.spec_id)
        if not isinstance(self.original_text_sha256, str) or not _SHA256_HEX_RE.match(
            self.original_text_sha256
        ):
            raise ValueError("original_text_sha256 must be a 64-character lowercase hex SHA-256.")
        if not isinstance(self.normalized_text_sha256, str) or not _SHA256_HEX_RE.match(
            self.normalized_text_sha256
        ):
            raise ValueError("normalized_text_sha256 must be a 64-character lowercase hex SHA-256.")
        if self.run_id is not None:
            _require_non_empty_str("run_id", self.run_id)
        if not isinstance(self.overall_verdict, OracleVerdictKind):
            raise ValueError("overall_verdict must be an OracleVerdictKind.")
        _require_tuple("requirement_results", self.requirement_results)
        _require_tuple("global_invariant_results", self.global_invariant_results)
        _require_tuple("trace_sequence_ids", self.trace_sequence_ids)
        if not isinstance(self.counts_by_verdict, Mapping):
            raise ValueError("counts_by_verdict must be a Mapping.")

        valid_keys = {kind.value for kind in OracleVerdictKind}
        copied_counts: dict[str, int] = {}
        for key, value in self.counts_by_verdict.items():
            if key not in valid_keys:
                raise ValueError(f"Invalid verdict key {key!r} in counts_by_verdict.")
            copied_counts[key] = _require_non_negative_int(f"counts_by_verdict[{key!r}]", value)
        object.__setattr__(self, "counts_by_verdict", MappingProxyType(copied_counts))
