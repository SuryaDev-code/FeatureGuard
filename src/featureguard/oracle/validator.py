"""Deterministic validator for FeatureGuard OracleMapping contracts.

Documented claim-reference syntax:
- Setup assertions: ``"setup"`` or ``"preconditions[<index>]"``
- Target assertions: ``"expected_outcomes[<index>]"``, ``"constraints[<index>]"``,
  or ``"invariants[<index>]"``
- Non-evaluable claim references: ``"expected_outcomes[<index>]"`` or
  ``"constraints[<index>]"``
- Global invariant assertions: ``"global_invariants[<index>]"``
where ``<index>`` is a base-10 non-negative integer without leading zeros.
"""

from collections.abc import Mapping
import re
from typing import Any

from featureguard.models import TestSequence
from featureguard.oracle.models import (
    GlobalInvariantBinding,
    OracleAssertion,
    OracleMapping,
    RequirementBinding,
)
from featureguard.requirements.models import (
    AtomicRequirement,
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    Invariant,
    ProvenanceKind,
)
from featureguard.requirements.validator import is_authoritative_claim


_INDEXED_CLAIM_RE = re.compile(
    r"^(preconditions|expected_outcomes|constraints|invariants|global_invariants)\[(0|[1-9][0-9]*)\]$"
)
_AUTHORITATIVE_PROVENANCES = frozenset({ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED})


class OracleMappingValidationError(ValueError):
    """Raised when an OracleMapping violates structural, scope, or provenance rules."""


def _parse_indexed_ref(claim_ref: str, allowed_fields: set[str]) -> tuple[str, int]:
    match = _INDEXED_CLAIM_RE.match(claim_ref)
    if match is None:
        raise OracleMappingValidationError(
            f"Invalid claim_ref syntax {claim_ref!r}; expected one of {sorted(allowed_fields)}[<index>]."
        )
    field_name, index_str = match.group(1), match.group(2)
    if field_name not in allowed_fields:
        raise OracleMappingValidationError(
            f"Claim reference {claim_ref!r} is not allowed here; expected {sorted(allowed_fields)}."
        )
    return field_name, int(index_str)


def _index_sequences(
    sequences: Mapping[str, TestSequence],
) -> dict[str, dict[str, int]]:
    """Return {sequence_id: {step_id: order_index}} and reject mismatched keys."""
    indexed: dict[str, dict[str, int]] = {}
    for seq_key, sequence in sequences.items():
        if seq_key != sequence.sequence_id:
            raise OracleMappingValidationError(
                f"Sequence key {seq_key!r} does not match TestSequence.sequence_id "
                f"{sequence.sequence_id!r}."
            )
        step_map: dict[str, int] = {}
        for idx, step in enumerate(sequence.steps):
            if step.step_id in step_map:
                raise OracleMappingValidationError(
                    f"Sequence {sequence.sequence_id!r} contains duplicate step_id {step.step_id!r}."
                )
            step_map[step.step_id] = idx
        indexed[sequence.sequence_id] = step_map
    return indexed


def _register_assertion_id(assertion: OracleAssertion, seen_ids: set[str]) -> None:
    if assertion.assertion_id in seen_ids:
        raise OracleMappingValidationError(
            f"Duplicate assertion_id {assertion.assertion_id!r} in OracleMapping."
        )
    seen_ids.add(assertion.assertion_id)


def _check_no_duplicate_or_contradictory_assertions(
    assertions: tuple[OracleAssertion, ...],
    owner_label: str,
) -> None:
    seen_targets: dict[tuple[Any, ...], Any] = {}
    for assertion in assertions:
        key = (
            assertion.claim_ref,
            assertion.sequence_id,
            assertion.step_id,
            assertion.kind,
            assertion.json_path,
            assertion.var_name,
        )
        if key in seen_targets:
            previous_expected = seen_targets[key]
            if previous_expected != assertion.expected:
                raise OracleMappingValidationError(
                    f"{owner_label} has contradictory assertions for {key!r}: "
                    f"{previous_expected!r} vs {assertion.expected!r}."
                )
            raise OracleMappingValidationError(
                f"{owner_label} has duplicate assertion mapping for {key!r}."
            )
        seen_targets[key] = assertion.expected


def _validate_invariant_authority(invariant: Invariant) -> None:
    if invariant.provenance not in _AUTHORITATIVE_PROVENANCES:
        raise OracleMappingValidationError(
            f"Invariant {invariant.invariant_id!r} has non-authoritative provenance "
            f"{invariant.provenance.value!r} and cannot be mapped to pass/fail assertions."
        )
    if invariant.evaluability is not EvaluabilityKind.STRUCTURED_CANDIDATE:
        raise OracleMappingValidationError(
            f"Invariant {invariant.invariant_id!r} has evaluability {invariant.evaluability.value!r}; "
            "only STRUCTURED_CANDIDATE invariants may carry OracleAssertions."
        )


def _validate_setup_assertion(
    assertion: OracleAssertion,
    req: AtomicRequirement,
    setup_pairs: set[tuple[str, str]],
) -> None:
    if assertion.requirement_id != req.requirement_id:
        raise OracleMappingValidationError(
            f"Setup assertion {assertion.assertion_id!r} requirement_id "
            f"{assertion.requirement_id!r} does not match {req.requirement_id!r}."
        )
    if assertion.invariant_id is not None:
        raise OracleMappingValidationError(
            f"Setup assertion {assertion.assertion_id!r} must not set invariant_id."
        )
    if (assertion.sequence_id, assertion.step_id) not in setup_pairs:
        raise OracleMappingValidationError(
            f"Setup assertion {assertion.assertion_id!r} targets "
            f"({assertion.sequence_id!r}, {assertion.step_id!r}), which is not in setup_step_ids."
        )
    if assertion.claim_ref == "setup":
        return
    _, index = _parse_indexed_ref(assertion.claim_ref, {"preconditions"})
    if index >= len(req.preconditions):
        raise OracleMappingValidationError(
            f"Setup assertion {assertion.assertion_id!r} references missing {assertion.claim_ref!r} "
            f"on {req.requirement_id}."
        )
    claim = req.preconditions[index]
    if not is_authoritative_claim(claim):
        raise OracleMappingValidationError(
            f"Setup assertion {assertion.assertion_id!r} references non-authoritative claim "
            f"{assertion.claim_ref!r} ({claim.provenance.value})."
        )


def _validate_target_assertion(
    assertion: OracleAssertion,
    req: AtomicRequirement,
    target_pairs: set[tuple[str, str]],
) -> str:
    if assertion.requirement_id != req.requirement_id:
        raise OracleMappingValidationError(
            f"Target assertion {assertion.assertion_id!r} requirement_id "
            f"{assertion.requirement_id!r} does not match {req.requirement_id!r}."
        )
    if (assertion.sequence_id, assertion.step_id) not in target_pairs:
        raise OracleMappingValidationError(
            f"Target assertion {assertion.assertion_id!r} targets "
            f"({assertion.sequence_id!r}, {assertion.step_id!r}), which is not in target_step_ids."
        )

    field_name, index = _parse_indexed_ref(
        assertion.claim_ref, {"expected_outcomes", "constraints", "invariants"}
    )
    if field_name == "invariants":
        if index >= len(req.invariants):
            raise OracleMappingValidationError(
                f"Target assertion {assertion.assertion_id!r} references missing "
                f"{assertion.claim_ref!r} on {req.requirement_id}."
            )
        inv = req.invariants[index]
        if assertion.invariant_id != inv.invariant_id:
            raise OracleMappingValidationError(
                f"Target assertion {assertion.assertion_id!r} invariant_id "
                f"{assertion.invariant_id!r} does not match {inv.invariant_id!r}."
            )
        _validate_invariant_authority(inv)
        return assertion.claim_ref

    if assertion.invariant_id is not None:
        raise OracleMappingValidationError(
            f"Claim assertion {assertion.assertion_id!r} for {assertion.claim_ref!r} "
            "must not set invariant_id."
        )
    collection = req.expected_outcomes if field_name == "expected_outcomes" else req.constraints
    if index >= len(collection):
        raise OracleMappingValidationError(
            f"Target assertion {assertion.assertion_id!r} references missing "
            f"{assertion.claim_ref!r} on {req.requirement_id}."
        )
    claim = collection[index]
    if not is_authoritative_claim(claim):
        raise OracleMappingValidationError(
            f"Target assertion {assertion.assertion_id!r} references non-authoritative claim "
            f"{assertion.claim_ref!r} ({claim.provenance.value})."
        )
    return assertion.claim_ref


def _validate_requirement_binding(
    binding: RequirementBinding,
    req_index: Mapping[str, AtomicRequirement],
    seq_step_index: Mapping[str, Mapping[str, int]],
    seen_assertion_ids: set[str],
) -> None:
    req = req_index.get(binding.requirement_id)
    if req is None:
        raise OracleMappingValidationError(
            f"RequirementBinding references unknown requirement_id {binding.requirement_id!r}."
        )

    seen_scope_sequences: set[str] = set()
    setup_pairs: set[tuple[str, str]] = set()
    target_pairs: set[tuple[str, str]] = set()

    for scope in binding.scopes:
        if scope.sequence_id in seen_scope_sequences:
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} has duplicate scope for sequence "
                f"{scope.sequence_id!r}."
            )
        seen_scope_sequences.add(scope.sequence_id)

        steps = seq_step_index.get(scope.sequence_id)
        if steps is None:
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} references unknown sequence "
                f"{scope.sequence_id!r}."
            )
        for step_id in scope.setup_step_ids:
            if step_id not in steps:
                raise OracleMappingValidationError(
                    f"RequirementBinding {binding.requirement_id} setup step {step_id!r} "
                    f"does not exist in sequence {scope.sequence_id!r}."
                )
            setup_pairs.add((scope.sequence_id, step_id))
        for step_id in scope.target_step_ids:
            if step_id not in steps:
                raise OracleMappingValidationError(
                    f"RequirementBinding {binding.requirement_id} target step {step_id!r} "
                    f"does not exist in sequence {scope.sequence_id!r}."
                )
            target_pairs.add((scope.sequence_id, step_id))
        if scope.setup_step_ids:
            max_setup_idx = max(steps[s] for s in scope.setup_step_ids)
            min_target_idx = min(steps[t] for t in scope.target_step_ids)
            if max_setup_idx >= min_target_idx:
                raise OracleMappingValidationError(
                    f"RequirementBinding {binding.requirement_id} setup_step_ids must precede "
                    f"target_step_ids in sequence {scope.sequence_id!r}."
                )

    covered_setup_pairs: set[tuple[str, str]] = set()
    setup_asserted_refs: set[str] = set()
    for assertion in binding.setup_assertions:
        _register_assertion_id(assertion, seen_assertion_ids)
        _validate_setup_assertion(assertion, req, setup_pairs)
        covered_setup_pairs.add((assertion.sequence_id, assertion.step_id))
        if assertion.claim_ref != "setup":
            setup_asserted_refs.add(assertion.claim_ref)

    missing_setup_assertions = setup_pairs - covered_setup_pairs
    if missing_setup_assertions:
        raise OracleMappingValidationError(
            f"RequirementBinding {binding.requirement_id} has setup steps without setup assertions: "
            f"{sorted(missing_setup_assertions)}."
        )

    asserted_claim_refs: set[str] = set()
    for assertion in binding.target_assertions:
        _register_assertion_id(assertion, seen_assertion_ids)
        ref = _validate_target_assertion(assertion, req, target_pairs)
        asserted_claim_refs.add(ref)

    _check_no_duplicate_or_contradictory_assertions(
        binding.setup_assertions, f"RequirementBinding {binding.requirement_id} setup"
    )
    _check_no_duplicate_or_contradictory_assertions(
        binding.target_assertions, f"RequirementBinding {binding.requirement_id} target"
    )

    allowed_non_eval_fields = {"expected_outcomes", "constraints"}
    if binding.require_precondition_coverage:
        allowed_non_eval_fields.add("preconditions")

    non_eval_refs: set[str] = set()
    for ref in binding.non_evaluable_claim_refs:
        if ref in non_eval_refs:
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} has duplicate non_evaluable_claim_ref {ref!r}."
            )
        field_name, index = _parse_indexed_ref(ref, allowed_non_eval_fields)
        if field_name == "expected_outcomes":
            collection = req.expected_outcomes
        elif field_name == "preconditions":
            collection = req.preconditions
        else:
            collection = req.constraints
        if index >= len(collection):
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} non_evaluable_claim_ref {ref!r} "
                "does not exist."
            )
        claim = collection[index]
        if not is_authoritative_claim(claim):
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} non_evaluable_claim_ref {ref!r} "
                f"is non-authoritative ({claim.provenance.value})."
            )
        if ref in asserted_claim_refs or (
            binding.require_precondition_coverage and ref in setup_asserted_refs
        ):
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} claim {ref!r} cannot appear in both "
                "assertions and non_evaluable_claim_refs."
            )
        non_eval_refs.add(ref)

    attested_claim_refs: set[str] = set()
    for att in binding.attested_conditions:
        if att.requirement_id != req.requirement_id:
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} attested condition requirement_id "
                f"{att.requirement_id!r} does not match {req.requirement_id!r}."
            )
        field_name, index = _parse_indexed_ref(att.claim_ref, {"preconditions", "constraints"})
        collection = req.preconditions if field_name == "preconditions" else req.constraints
        if index >= len(collection):
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} attested condition {att.claim_ref!r} "
                "does not exist."
            )
        claim = collection[index]
        if not is_authoritative_claim(claim):
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} attested condition {att.claim_ref!r} "
                f"is non-authoritative ({claim.provenance.value})."
            )
        if att.claim_ref in attested_claim_refs:
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} has duplicate attested condition "
                f"{att.claim_ref!r}."
            )
        if att.claim_ref in asserted_claim_refs or att.claim_ref in non_eval_refs or (
            binding.require_precondition_coverage and att.claim_ref in setup_asserted_refs
        ):
            raise OracleMappingValidationError(
                f"RequirementBinding {binding.requirement_id} claim {att.claim_ref!r} cannot be "
                "attested while also asserted or marked non-evaluable."
            )
        attested_claim_refs.add(att.claim_ref)

    required_claim_refs = {
        f"expected_outcomes[{idx}]"
        for idx, claim in enumerate(req.expected_outcomes)
        if is_authoritative_claim(claim)
    } | {
        f"constraints[{idx}]"
        for idx, claim in enumerate(req.constraints)
        if is_authoritative_claim(claim)
    }
    covered_refs = asserted_claim_refs | non_eval_refs | attested_claim_refs
    if binding.require_precondition_coverage:
        required_claim_refs |= {
            f"preconditions[{idx}]"
            for idx, claim in enumerate(req.preconditions)
            if is_authoritative_claim(claim)
        }
        covered_refs |= setup_asserted_refs
    uncovered = sorted(required_claim_refs - covered_refs)
    if uncovered:
        raise OracleMappingValidationError(
            f"RequirementBinding {binding.requirement_id} leaves authoritative claims unmapped: "
            f"{uncovered}."
        )


def _validate_global_invariant_binding(
    binding: GlobalInvariantBinding,
    global_inv_index: Mapping[str, tuple[int, Invariant]],
    seq_step_index: Mapping[str, Mapping[str, int]],
    seen_assertion_ids: set[str],
) -> None:
    entry = global_inv_index.get(binding.invariant_id)
    if entry is None:
        raise OracleMappingValidationError(
            f"GlobalInvariantBinding references unknown global invariant {binding.invariant_id!r}."
        )
    inv_idx, inv = entry
    _validate_invariant_authority(inv)

    required_seqs = set(binding.required_sequence_ids)
    for seq_id in binding.required_sequence_ids:
        if seq_id not in seq_step_index:
            raise OracleMappingValidationError(
                f"GlobalInvariantBinding {binding.invariant_id!r} references unknown sequence "
                f"{seq_id!r}."
            )

    expected_claim_ref = f"global_invariants[{inv_idx}]"
    covered_seqs: set[str] = set()
    for assertion in binding.assertions:
        _register_assertion_id(assertion, seen_assertion_ids)
        if assertion.requirement_id is not None:
            raise OracleMappingValidationError(
                f"Global invariant assertion {assertion.assertion_id!r} must not set requirement_id."
            )
        if assertion.invariant_id != binding.invariant_id:
            raise OracleMappingValidationError(
                f"Global invariant assertion {assertion.assertion_id!r} invariant_id "
                f"{assertion.invariant_id!r} does not match {binding.invariant_id!r}."
            )
        field_name, idx = _parse_indexed_ref(assertion.claim_ref, {"global_invariants"})
        if assertion.claim_ref != expected_claim_ref or (field_name == "global_invariants" and idx != inv_idx):
            raise OracleMappingValidationError(
                f"Global invariant assertion {assertion.assertion_id!r} claim_ref "
                f"{assertion.claim_ref!r} must be {expected_claim_ref!r}."
            )
        if assertion.sequence_id not in required_seqs:
            raise OracleMappingValidationError(
                f"Global invariant assertion {assertion.assertion_id!r} targets sequence "
                f"{assertion.sequence_id!r}, which is not in required_sequence_ids."
            )
        steps = seq_step_index[assertion.sequence_id]
        if assertion.step_id not in steps:
            raise OracleMappingValidationError(
                f"Global invariant assertion {assertion.assertion_id!r} references unknown step "
                f"{assertion.step_id!r} in sequence {assertion.sequence_id!r}."
            )
        covered_seqs.add(assertion.sequence_id)

    missing_seqs = sorted(required_seqs - covered_seqs)
    if missing_seqs:
        raise OracleMappingValidationError(
            f"GlobalInvariantBinding {binding.invariant_id!r} has required sequences without "
            f"assertions: {missing_seqs}."
        )

    _check_no_duplicate_or_contradictory_assertions(
        binding.assertions, f"GlobalInvariantBinding {binding.invariant_id}"
    )


def validate_oracle_mapping(
    mapping: OracleMapping,
    spec: ExpectedBehaviourSpec,
    sequences: Mapping[str, TestSequence],
) -> None:
    """Validate an OracleMapping against an ExpectedBehaviourSpec and TestSequences."""
    if mapping.spec_id != spec.spec_id:
        raise OracleMappingValidationError(
            f"OracleMapping.spec_id {mapping.spec_id!r} does not match "
            f"ExpectedBehaviourSpec.spec_id {spec.spec_id!r}."
        )

    req_index = {req.requirement_id: req for req in spec.requirements}
    global_inv_index = {
        inv.invariant_id: (idx, inv) for idx, inv in enumerate(spec.global_invariants)
    }
    seq_step_index = _index_sequences(sequences)

    seen_req_ids: set[str] = set()
    seen_global_inv_ids: set[str] = set()
    seen_assertion_ids: set[str] = set()

    for binding in mapping.bindings:
        if binding.requirement_id in seen_req_ids:
            raise OracleMappingValidationError(
                f"Duplicate RequirementBinding for requirement_id {binding.requirement_id!r}."
            )
        seen_req_ids.add(binding.requirement_id)
        _validate_requirement_binding(binding, req_index, seq_step_index, seen_assertion_ids)

    for inv_binding in mapping.global_invariant_bindings:
        if inv_binding.invariant_id in seen_global_inv_ids:
            raise OracleMappingValidationError(
                f"Duplicate GlobalInvariantBinding for invariant_id {inv_binding.invariant_id!r}."
            )
        seen_global_inv_ids.add(inv_binding.invariant_id)
        _validate_global_invariant_binding(
            inv_binding, global_inv_index, seq_step_index, seen_assertion_ids
        )
