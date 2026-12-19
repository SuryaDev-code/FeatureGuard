"""Deterministic assertion-strength classification and weak-test analysis (M18.4).

Rules:
    - Classification is strictly semantic and deterministic (zero AI scores).
    - Assertion count NEVER inflates strength (10 WEAK checks remain WEAK).
    - Every finding is strictly advisory and never alters M4 verdicts.
    - Never stores raw response bodies, headers, credentials, or secrets.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
import json
from typing import Any

from featureguard.coverage.config import CoverageLimits
from featureguard.coverage.models import AssertionStrength, compute_coverage_id
from featureguard.oracle.models import AssertionKind, OracleAssertion

_STRENGTH_RANK: dict[AssertionStrength, int] = {
    AssertionStrength.WEAK: 1,
    AssertionStrength.MODERATE: 2,
    AssertionStrength.STRONG: 3,
}


class WeakTestFindingKind(StrEnum):
    """Category of deterministic weak-assertion or redundancy finding."""

    STATUS_ONLY = "status_only"
    EXISTENCE_ONLY = "existence_only"
    GENERIC_BODY_CONTAINS = "generic_body_contains"
    REDUNDANT_DUPLICATE = "redundant_duplicate"
    SUBSUMED_ASSERTION = "subsumed_assertion"
    TOO_WEAK_FOR_CLAIM = "too_weak_for_claim"
    UNLINKED_PROVENANCE = "unlinked_provenance"


@dataclass(frozen=True)
class AssertionQualityAssessment:
    """Semantic strength assessment for a single OracleAssertion."""

    assertion_id: str
    sequence_id: str
    step_id: str
    claim_ref: str
    requirement_id: str | None
    kind: AssertionKind
    strength: AssertionStrength
    reasons: tuple[str, ...]
    is_negative_case: bool = False
    advisory_only: bool = True


@dataclass(frozen=True)
class WeakTestFinding:
    """Actionable, advisory finding highlighting weak or redundant assertions."""

    finding_id: str
    kind: WeakTestFindingKind
    assertion_ids: tuple[str, ...]
    sequence_id: str
    step_id: str | None
    claim_ref: str | None
    reason: str
    evidence_refs: tuple[str, ...]
    suggested_improvement: str
    advisory_only: bool = True


@dataclass(frozen=True)
class AssertionGroupAnalysis:
    """Deterministic scenario- or requirement-level assertion quality summary."""

    total_assertions: int
    unique_semantic_count: int
    weak_count: int
    moderate_count: int
    strong_count: int
    strongest: AssertionStrength | None
    redundant_assertion_ids: tuple[str, ...]
    assessments: tuple[AssertionQualityAssessment, ...]
    findings: tuple[WeakTestFinding, ...]
    truncated: bool = False
    advisory_only: bool = True


def _canonical_expected(value: Any) -> str:
    if isinstance(value, Mapping):
        return json.dumps(
            {str(k): _canonical_expected(v) for k, v in sorted(value.items())},
            sort_keys=True,
            separators=(",", ":"),
        )
    if isinstance(value, (list, tuple)):
        return json.dumps([_canonical_expected(v) for v in value], separators=(",", ":"))
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _semantic_signature(a: OracleAssertion) -> str:
    return "|".join(
        (
            a.sequence_id,
            a.step_id,
            a.kind.value,
            a.json_path or "",
            a.var_name or "",
            (a.header_name or "").strip().lower(),
            a.baseline_step_id or "",
            _canonical_expected(a.expected),
        )
    )


def classify_assertion_strength(
    assertion: OracleAssertion,
    *,
    is_negative_case: bool = False,
    claim_kind: str | None = None,
) -> AssertionQualityAssessment:
    """Classify one ``OracleAssertion`` deterministically by semantic strength."""
    kind = assertion.kind
    reasons: list[str] = []
    norm_claim_kind = (claim_kind or "").strip().lower()

    if kind is AssertionKind.HTTP_STATUS:
        strength = AssertionStrength.WEAK
        reasons.append("Checks HTTP status code only; does not validate payload or state.")
    elif kind in {AssertionKind.JSON_FIELD_EXISTS, AssertionKind.EXTRACTED_VAR_EXISTS}:
        strength = AssertionStrength.WEAK
        reasons.append("Checks presence only without verifying type, content, or value.")
    elif kind is AssertionKind.BODY_CONTAINS:
        expected_text = str(assertion.expected or "").strip()
        if len(expected_text) <= 2:
            strength = AssertionStrength.WEAK
            reasons.append("Short generic substring match is prone to false positives.")
        else:
            strength = AssertionStrength.MODERATE
            reasons.append("Substring check validates partial text without exact structure.")
    elif kind in {
        AssertionKind.JSON_FIELD_NOT_EMPTY,
        AssertionKind.JSON_FIELD_TYPE,
        AssertionKind.JSON_FIELD_NOT_EQUALS,
        AssertionKind.LIST_LENGTH,
        AssertionKind.RESPONSE_HEADER_EQUALS,
    }:
        strength = AssertionStrength.MODERATE
        reasons.append(f"{kind.value} checks structure, header, or non-exact constraint.")
    elif kind is AssertionKind.JSON_FIELD_EQUALS:
        if assertion.expected is None:
            strength = AssertionStrength.MODERATE
            reasons.append("Exact null match confirms absence of value, not rich payload equality.")
        else:
            strength = AssertionStrength.STRONG
            reasons.append("Checks exact JSON field value equality.")
    elif kind is AssertionKind.NUMERIC_COMPARE:
        strength = AssertionStrength.STRONG
        reasons.append("Checks explicit finite numeric boundary constraint.")
    elif kind is AssertionKind.STATE_DELTA_CHECK:
        op = assertion.expected.get("op") if isinstance(assertion.expected, Mapping) else None
        if op in {"incremented", "decremented"}:
            strength = AssertionStrength.STRONG
            reasons.append(f"Directional state delta check ({op}) verifies ordered mutation.")
        elif op == "unchanged" and norm_claim_kind in {"idempotency", "invariant", "read_only"}:
            strength = AssertionStrength.STRONG
            reasons.append("Invariance delta check directly matches read-only/idempotency claim.")
        else:
            strength = AssertionStrength.MODERATE
            reasons.append(
                f"State delta ({op}) confirms change/unchanged only without exact directional value."
            )
    else:
        strength = AssertionStrength.WEAK
        reasons.append("Unrecognized assertion kind classified conservatively as WEAK.")

    if is_negative_case:
        reasons.append("Bound to negative/error-path scenario context.")

    return AssertionQualityAssessment(
        assertion_id=assertion.assertion_id,
        sequence_id=assertion.sequence_id,
        step_id=assertion.step_id,
        claim_ref=assertion.claim_ref,
        requirement_id=assertion.requirement_id,
        kind=kind,
        strength=strength,
        reasons=tuple(reasons),
        is_negative_case=is_negative_case,
        advisory_only=True,
    )


def analyze_assertion_group(
    assertions: Sequence[OracleAssertion],
    *,
    claim_kinds: Mapping[str, str] | None = None,
    negative_assertion_ids: frozenset[str] = frozenset(),
    limits: CoverageLimits | None = None,
) -> AssertionGroupAnalysis:
    """Deterministically analyze a group of assertions for strength & weakness."""
    active_limits = limits or CoverageLimits()
    ordered = sorted(assertions, key=lambda a: (a.sequence_id, a.step_id, a.assertion_id))
    truncated = len(ordered) > active_limits.max_claims
    bounded = ordered[: active_limits.max_claims]

    ck_map = claim_kinds or {}
    assessments: list[AssertionQualityAssessment] = []
    findings: list[WeakTestFinding] = []
    redundant_ids: list[str] = []

    seen_sigs: dict[str, OracleAssertion] = {}
    eq_paths: set[tuple[str, str, str]] = {
        (a.sequence_id, a.step_id, a.json_path)
        for a in bounded
        if a.kind is AssertionKind.JSON_FIELD_EQUALS and a.json_path is not None
    }

    by_claim: dict[tuple[str, str], list[AssertionQualityAssessment]] = {}
    by_seq: dict[str, list[AssertionQualityAssessment]] = {}

    for a in bounded:
        ck = ck_map.get(a.claim_ref)
        asm = classify_assertion_strength(
            a,
            is_negative_case=(a.assertion_id in negative_assertion_ids),
            claim_kind=ck,
        )
        assessments.append(asm)
        by_claim.setdefault((a.sequence_id, a.claim_ref), []).append(asm)
        by_seq.setdefault(a.sequence_id, []).append(asm)

        sig = _semantic_signature(a)
        if sig in seen_sigs:
            prev = seen_sigs[sig]
            redundant_ids.append(a.assertion_id)
            findings.append(
                WeakTestFinding(
                    finding_id=compute_coverage_id("wtf", "dup", prev.assertion_id, a.assertion_id),
                    kind=WeakTestFindingKind.REDUNDANT_DUPLICATE,
                    assertion_ids=(prev.assertion_id, a.assertion_id),
                    sequence_id=a.sequence_id,
                    step_id=a.step_id,
                    claim_ref=a.claim_ref,
                    reason=f"Duplicate of assertion {prev.assertion_id}; adds zero verification strength.",
                    evidence_refs=(prev.assertion_id, a.assertion_id),
                    suggested_improvement="Remove the duplicate assertion or replace it with a stronger behavioral check.",
                )
            )
        else:
            seen_sigs[sig] = a

        if (
            a.kind in {AssertionKind.JSON_FIELD_EXISTS, AssertionKind.JSON_FIELD_NOT_EMPTY}
            and a.json_path is not None
            and (a.sequence_id, a.step_id, a.json_path) in eq_paths
        ):
            redundant_ids.append(a.assertion_id)
            findings.append(
                WeakTestFinding(
                    finding_id=compute_coverage_id("wtf", "sub", a.assertion_id, a.json_path),
                    kind=WeakTestFindingKind.SUBSUMED_ASSERTION,
                    assertion_ids=(a.assertion_id,),
                    sequence_id=a.sequence_id,
                    step_id=a.step_id,
                    claim_ref=a.claim_ref,
                    reason=f"Subsumed by JSON_FIELD_EQUALS on '{a.json_path}' at step '{a.step_id}'.",
                    evidence_refs=(a.assertion_id,),
                    suggested_improvement="Drop redundant existence/non-empty check when exact equality already covers it.",
                )
            )

        if a.kind in {AssertionKind.JSON_FIELD_EXISTS, AssertionKind.EXTRACTED_VAR_EXISTS}:
            findings.append(
                WeakTestFinding(
                    finding_id=compute_coverage_id("wtf", "exists", a.assertion_id),
                    kind=WeakTestFindingKind.EXISTENCE_ONLY,
                    assertion_ids=(a.assertion_id,),
                    sequence_id=a.sequence_id,
                    step_id=a.step_id,
                    claim_ref=a.claim_ref,
                    reason="Presence check alone cannot distinguish correct from incorrect field values.",
                    evidence_refs=(a.assertion_id,),
                    suggested_improvement="Add JSON_FIELD_TYPE, JSON_FIELD_EQUALS, or NUMERIC_COMPARE.",
                )
            )
        elif a.kind is AssertionKind.BODY_CONTAINS and asm.strength is AssertionStrength.WEAK:
            findings.append(
                WeakTestFinding(
                    finding_id=compute_coverage_id("wtf", "body", a.assertion_id),
                    kind=WeakTestFindingKind.GENERIC_BODY_CONTAINS,
                    assertion_ids=(a.assertion_id,),
                    sequence_id=a.sequence_id,
                    step_id=a.step_id,
                    claim_ref=a.claim_ref,
                    reason="Short substring check cannot reliably distinguish valid from invalid payloads.",
                    evidence_refs=(a.assertion_id,),
                    suggested_improvement="Assert specific JSON fields or exact values instead.",
                )
            )

        if not a.requirement_id and not a.invariant_id:
            findings.append(
                WeakTestFinding(
                    finding_id=compute_coverage_id("wtf", "unlinked", a.assertion_id),
                    kind=WeakTestFindingKind.UNLINKED_PROVENANCE,
                    assertion_ids=(a.assertion_id,),
                    sequence_id=a.sequence_id,
                    step_id=a.step_id,
                    claim_ref=a.claim_ref,
                    reason="Assertion lacks requirement_id and invariant_id provenance link.",
                    evidence_refs=(a.assertion_id,),
                    suggested_improvement="Link assertion to its owning AtomicRequirement or Invariant ID.",
                )
            )

    for seq_id, seq_asms in sorted(by_seq.items()):
        if seq_asms and all(x.kind is AssertionKind.HTTP_STATUS for x in seq_asms):
            a_ids = tuple(x.assertion_id for x in seq_asms)
            findings.append(
                WeakTestFinding(
                    finding_id=compute_coverage_id("wtf", "status_only", seq_id),
                    kind=WeakTestFindingKind.STATUS_ONLY,
                    assertion_ids=a_ids,
                    sequence_id=seq_id,
                    step_id=None,
                    claim_ref=None,
                    reason=f"Sequence '{seq_id}' relies solely on HTTP status code assertions.",
                    evidence_refs=a_ids,
                    suggested_improvement="Add payload value, schema type, or state-delta assertions.",
                )
            )

    for (seq_id, claim_ref), c_asms in sorted(by_claim.items()):
        ck = (ck_map.get(claim_ref) or "").strip().lower()
        if ck in {"mutation", "value", "boundary"} and all(
            x.strength is AssertionStrength.WEAK for x in c_asms
        ):
            a_ids = tuple(x.assertion_id for x in c_asms)
            findings.append(
                WeakTestFinding(
                    finding_id=compute_coverage_id("wtf", "weak_claim", seq_id, claim_ref),
                    kind=WeakTestFindingKind.TOO_WEAK_FOR_CLAIM,
                    assertion_ids=a_ids,
                    sequence_id=seq_id,
                    step_id=None,
                    claim_ref=claim_ref,
                    reason=f"Claim '{claim_ref}' ({ck}) is verified only by WEAK assertion(s).",
                    evidence_refs=a_ids,
                    suggested_improvement="Add JSON_FIELD_EQUALS, NUMERIC_COMPARE, or directional STATE_DELTA_CHECK.",
                )
            )

    weak_count = sum(1 for x in assessments if x.strength is AssertionStrength.WEAK)
    mod_count = sum(1 for x in assessments if x.strength is AssertionStrength.MODERATE)
    strong_count = sum(1 for x in assessments if x.strength is AssertionStrength.STRONG)
    strongest = (
        max((x.strength for x in assessments), key=lambda s: _STRENGTH_RANK[s])
        if assessments
        else None
    )

    sorted_findings = tuple(sorted(findings, key=lambda f: f.finding_id))
    if len(sorted_findings) > active_limits.max_gaps:
        sorted_findings = sorted_findings[: active_limits.max_gaps]
        truncated = True

    return AssertionGroupAnalysis(
        total_assertions=len(assessments),
        unique_semantic_count=len(seen_sigs),
        weak_count=weak_count,
        moderate_count=mod_count,
        strong_count=strong_count,
        strongest=strongest,
        redundant_assertion_ids=tuple(sorted(set(redundant_ids))),
        assessments=tuple(assessments),
        findings=sorted_findings,
        truncated=truncated,
        advisory_only=True,
    )
