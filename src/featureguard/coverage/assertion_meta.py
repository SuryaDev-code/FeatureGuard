"""Immutable, versioned AssertionMetadataSidecar models and serialization (M19.2).

Stores the minimum redacted assertion-level metadata needed by M18 coverage
analysis across separate CLI invocations (planned path:
``<project_root>/runs/<run_name>.assertion_meta.json``).

Security & Integrity Notes:
    - Never persists raw ExecutionTrace objects, HTTP response/request bodies,
      authorization headers, cookies, tokens, secrets, or candidate source code.
    - ``expected_sha256`` enables deterministic duplicate detection without
      storing raw literals. It is NOT a privacy boundary for low-entropy
      values (e.g., small integers or short strings can be dictionary-guessed).
    - Canonical ``content_sha256`` detects accidental corruption, truncation,
      or casual mismatch. It does NOT provide cryptographic authentication
      against an attacker with write access to both the sidecar and RunRecord.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any

from featureguard.coverage.models import AssertionStrength
from featureguard.oracle.models import AssertionKind, OracleVerdictKind

ASSERTION_META_SCHEMA_VERSION = "1.0"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_FORBIDDEN_KEYS = frozenset(
    {
        "response_body",
        "raw_body",
        "request_body",
        "headers",
        "response_headers",
        "request_headers",
        "authorization",
        "password",
        "passwd",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "secret",
        "client_secret",
        "private_key",
        "cookie",
        "set-cookie",
        "source_code",
        "execution_trace",
        "observations",
    }
)

_ALLOWED_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "run_id",
        "workflow_id",
        "spec_id",
        "spec_hashes",
        "assertions",
        "sequence_summaries",
        "content_sha256",
    }
)

_ALLOWED_ASSERTION_KEYS = frozenset(
    {
        "assertion_id",
        "requirement_id",
        "invariant_id",
        "claim_ref",
        "sequence_id",
        "step_id",
        "kind",
        "json_path",
        "var_name",
        "header_name",
        "baseline_step_id",
        "expected_summary",
        "verdict",
        "redacted_placeholder_observed",
        "strength",
    }
)

_ALLOWED_EXPECTED_SUMMARY_KEYS = frozenset(
    {"value_type", "op", "is_null", "is_short_literal", "expected_sha256"}
)

_ALLOWED_SEQUENCE_KEYS = frozenset(
    {"sequence_id", "step_ids", "observed_step_ids", "aborted", "complete"}
)


def _req_positive_int(name: str, value: object, *, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must not exceed {maximum}.")
    return value


def _req_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value.strip()


def _req_opt_str(name: str, value: object) -> str | None:
    if value is None:
        return None
    return _req_str(name, value)


def _req_sha256(name: str, value: object) -> str:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise ValueError(f"{name} must be a 64-character lowercase hex SHA-256 digest.")
    return value


def _check_keys(
    raw: Mapping[str, Any],
    allowed: frozenset[str],
    label: str,
) -> None:
    unknown = set(raw.keys()) - allowed
    for key in sorted(unknown):
        if str(key).strip().lower() in _FORBIDDEN_KEYS:
            raise ValueError(f"Forbidden raw/secret field '{key}' in {label}.")
    if unknown:
        raise ValueError(f"Unsupported field(s) in {label}: {sorted(unknown)}.")


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key {k!r} is not allowed.")
        out[k] = v
    return out


def compute_expected_sha256(expected: Any) -> str:
    """Compute a deterministic digest of an expected assertion value.

    Privacy caveat: unsalted SHA-256 digests of low-entropy values can be
    dictionary-guessed; do not rely on this hash to conceal secrets.
    """
    encoded = json.dumps(
        expected,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class AssertionMetaLimits:
    """Bounded size and collection limits for AssertionMetadataSidecar."""

    max_assertions: int = 2_000
    max_sequences: int = 500
    max_steps_per_sequence: int = 200
    max_json_bytes: int = 2 * 1024 * 1024

    def __post_init__(self) -> None:
        _req_positive_int("max_assertions", self.max_assertions, maximum=20_000)
        _req_positive_int("max_sequences", self.max_sequences, maximum=5_000)
        _req_positive_int("max_steps_per_sequence", self.max_steps_per_sequence, maximum=2_000)
        _req_positive_int("max_json_bytes", self.max_json_bytes, maximum=16 * 1024 * 1024)


@dataclass(frozen=True)
class ExpectedValueSummary:
    """Compact structural summary of an expected value without storing literals."""

    value_type: str
    op: str | None = None
    is_null: bool = False
    is_short_literal: bool = False
    expected_sha256: str | None = None

    def __post_init__(self) -> None:
        _req_str("value_type", self.value_type)
        if self.op is not None:
            _req_str("op", self.op)
        if not isinstance(self.is_null, bool):
            raise ValueError("is_null must be a boolean.")
        if not isinstance(self.is_short_literal, bool):
            raise ValueError("is_short_literal must be a boolean.")
        if self.expected_sha256 is not None:
            _req_sha256("expected_sha256", self.expected_sha256)

    def to_dict(self) -> dict[str, Any]:
        return {
            "value_type": self.value_type,
            "op": self.op,
            "is_null": self.is_null,
            "is_short_literal": self.is_short_literal,
            "expected_sha256": self.expected_sha256,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ExpectedValueSummary:
        if not isinstance(raw, Mapping):
            raise ValueError("expected_summary must be a mapping.")
        _check_keys(raw, _ALLOWED_EXPECTED_SUMMARY_KEYS, "expected_summary")
        return cls(
            value_type=_req_str("value_type", raw.get("value_type")),
            op=_req_opt_str("op", raw.get("op")),
            is_null=bool(raw.get("is_null", False)),
            is_short_literal=bool(raw.get("is_short_literal", False)),
            expected_sha256=raw.get("expected_sha256"),
        )


@dataclass(frozen=True)
class PersistedAssertionMeta:
    """Minimal redacted metadata for one evaluated OracleAssertion."""

    assertion_id: str
    claim_ref: str
    sequence_id: str
    step_id: str
    kind: AssertionKind
    verdict: OracleVerdictKind
    strength: AssertionStrength
    expected_summary: ExpectedValueSummary
    requirement_id: str | None = None
    invariant_id: str | None = None
    json_path: str | None = None
    var_name: str | None = None
    header_name: str | None = None
    baseline_step_id: str | None = None
    redacted_placeholder_observed: bool = False

    def __post_init__(self) -> None:
        _req_str("assertion_id", self.assertion_id)
        _req_str("claim_ref", self.claim_ref)
        _req_str("sequence_id", self.sequence_id)
        _req_str("step_id", self.step_id)
        if not isinstance(self.kind, AssertionKind):
            raise ValueError("kind must be an AssertionKind.")
        if not isinstance(self.verdict, OracleVerdictKind):
            raise ValueError("verdict must be an OracleVerdictKind.")
        if not isinstance(self.strength, AssertionStrength):
            raise ValueError("strength must be an AssertionStrength.")
        if not isinstance(self.expected_summary, ExpectedValueSummary):
            raise ValueError("expected_summary must be an ExpectedValueSummary.")
        if not isinstance(self.redacted_placeholder_observed, bool):
            raise ValueError("redacted_placeholder_observed must be a boolean.")
        _req_opt_str("requirement_id", self.requirement_id)
        _req_opt_str("invariant_id", self.invariant_id)
        _req_opt_str("json_path", self.json_path)
        _req_opt_str("var_name", self.var_name)
        _req_opt_str("header_name", self.header_name)
        _req_opt_str("baseline_step_id", self.baseline_step_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "assertion_id": self.assertion_id,
            "requirement_id": self.requirement_id,
            "invariant_id": self.invariant_id,
            "claim_ref": self.claim_ref,
            "sequence_id": self.sequence_id,
            "step_id": self.step_id,
            "kind": self.kind.value,
            "json_path": self.json_path,
            "var_name": self.var_name,
            "header_name": self.header_name,
            "baseline_step_id": self.baseline_step_id,
            "expected_summary": self.expected_summary.to_dict(),
            "verdict": self.verdict.value,
            "redacted_placeholder_observed": self.redacted_placeholder_observed,
            "strength": self.strength.value,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> PersistedAssertionMeta:
        if not isinstance(raw, Mapping):
            raise ValueError("PersistedAssertionMeta must be a mapping.")
        _check_keys(raw, _ALLOWED_ASSERTION_KEYS, "PersistedAssertionMeta")
        return cls(
            assertion_id=_req_str("assertion_id", raw.get("assertion_id")),
            requirement_id=_req_opt_str("requirement_id", raw.get("requirement_id")),
            invariant_id=_req_opt_str("invariant_id", raw.get("invariant_id")),
            claim_ref=_req_str("claim_ref", raw.get("claim_ref")),
            sequence_id=_req_str("sequence_id", raw.get("sequence_id")),
            step_id=_req_str("step_id", raw.get("step_id")),
            kind=AssertionKind(str(raw.get("kind", ""))),
            json_path=_req_opt_str("json_path", raw.get("json_path")),
            var_name=_req_opt_str("var_name", raw.get("var_name")),
            header_name=_req_opt_str("header_name", raw.get("header_name")),
            baseline_step_id=_req_opt_str("baseline_step_id", raw.get("baseline_step_id")),
            expected_summary=ExpectedValueSummary.from_dict(raw.get("expected_summary", {})),
            verdict=OracleVerdictKind(str(raw.get("verdict", ""))),
            redacted_placeholder_observed=bool(raw.get("redacted_placeholder_observed", False)),
            strength=AssertionStrength(str(raw.get("strength", ""))),
        )


@dataclass(frozen=True)
class SequenceExecutionSummary:
    """Compact step-completion summary for one executed TestSequence (no bodies/headers)."""

    sequence_id: str
    step_ids: tuple[str, ...]
    observed_step_ids: tuple[str, ...]
    aborted: bool
    complete: bool

    def __post_init__(self) -> None:
        _req_str("sequence_id", self.sequence_id)
        if not isinstance(self.step_ids, tuple) or not all(isinstance(s, str) and s.strip() for s in self.step_ids):
            raise ValueError("step_ids must be a tuple of non-empty strings.")
        if not isinstance(self.observed_step_ids, tuple) or not all(
            isinstance(s, str) and s.strip() for s in self.observed_step_ids
        ):
            raise ValueError("observed_step_ids must be a tuple of non-empty strings.")
        if not isinstance(self.aborted, bool):
            raise ValueError("aborted must be a boolean.")
        if not isinstance(self.complete, bool):
            raise ValueError("complete must be a boolean.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence_id": self.sequence_id,
            "step_ids": list(self.step_ids),
            "observed_step_ids": list(self.observed_step_ids),
            "aborted": self.aborted,
            "complete": self.complete,
        }

    @classmethod
    def from_dict(
        cls,
        raw: Mapping[str, Any],
        *,
        max_steps: int = 200,
    ) -> SequenceExecutionSummary:
        if not isinstance(raw, Mapping):
            raise ValueError("SequenceExecutionSummary must be a mapping.")
        _check_keys(raw, _ALLOWED_SEQUENCE_KEYS, "SequenceExecutionSummary")
        step_ids = raw.get("step_ids", ())
        obs_ids = raw.get("observed_step_ids", ())
        if not isinstance(step_ids, (list, tuple)) or len(step_ids) > max_steps:
            raise ValueError("step_ids is invalid or exceeds max_steps_per_sequence.")
        if not isinstance(obs_ids, (list, tuple)) or len(obs_ids) > max_steps:
            raise ValueError("observed_step_ids is invalid or exceeds max_steps_per_sequence.")
        return cls(
            sequence_id=_req_str("sequence_id", raw.get("sequence_id")),
            step_ids=tuple(str(s) for s in step_ids),
            observed_step_ids=tuple(str(s) for s in obs_ids),
            aborted=bool(raw.get("aborted", False)),
            complete=bool(raw.get("complete", False)),
        )


@dataclass(frozen=True)
class AssertionMetadataSidecar:
    """Immutable, versioned assertion metadata sidecar contract (schema v1.0).

    Future companion RunRecord fields (NOT modified in M19.2):
        - ``assertion_meta_ref: str | None = None``
        - ``assertion_meta_sha256: str | None = None``
    """

    schema_version: str
    run_id: str
    workflow_id: str
    spec_id: str
    spec_hashes: tuple[str, str]
    assertions: tuple[PersistedAssertionMeta, ...] = ()
    sequence_summaries: tuple[SequenceExecutionSummary, ...] = ()

    def __post_init__(self) -> None:
        if self.schema_version != ASSERTION_META_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported AssertionMetadataSidecar schema_version {self.schema_version!r}; "
                f"expected {ASSERTION_META_SCHEMA_VERSION!r}."
            )
        _req_str("run_id", self.run_id)
        _req_str("workflow_id", self.workflow_id)
        _req_str("spec_id", self.spec_id)
        if not isinstance(self.spec_hashes, tuple) or len(self.spec_hashes) != 2:
            raise ValueError("spec_hashes must be a 2-tuple of SHA-256 hex digests.")
        _req_sha256("spec_hashes[0]", self.spec_hashes[0])
        _req_sha256("spec_hashes[1]", self.spec_hashes[1])
        if not isinstance(self.assertions, tuple):
            raise ValueError("assertions must be a tuple.")
        if not isinstance(self.sequence_summaries, tuple):
            raise ValueError("sequence_summaries must be a tuple.")

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "workflow_id": self.workflow_id,
            "spec_id": self.spec_id,
            "spec_hashes": [self.spec_hashes[0], self.spec_hashes[1]],
            "assertions": [a.to_dict() for a in self.assertions],
            "sequence_summaries": [s.to_dict() for s in self.sequence_summaries],
        }

    def content_sha256(self) -> str:
        return _canonical_sha256(self.canonical_payload())

    def to_dict(self) -> dict[str, Any]:
        data = self.canonical_payload()
        data["content_sha256"] = self.content_sha256()
        return data


def serialize_assertion_meta(
    sidecar: AssertionMetadataSidecar,
    *,
    limits: AssertionMetaLimits | None = None,
) -> dict[str, Any]:
    """Deterministically serialize an AssertionMetadataSidecar with strict bounds."""
    active = limits or AssertionMetaLimits()
    if len(sidecar.assertions) > active.max_assertions:
        raise ValueError("AssertionMetadataSidecar exceeds max_assertions limit.")
    if len(sidecar.sequence_summaries) > active.max_sequences:
        raise ValueError("AssertionMetadataSidecar exceeds max_sequences limit.")
    for seq in sidecar.sequence_summaries:
        if len(seq.step_ids) > active.max_steps_per_sequence or len(seq.observed_step_ids) > active.max_steps_per_sequence:
            raise ValueError("SequenceExecutionSummary exceeds max_steps_per_sequence limit.")
    payload = sidecar.to_dict()
    encoded_len = len(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    if encoded_len > active.max_json_bytes:
        raise ValueError(
            f"Serialized AssertionMetadataSidecar exceeds max_json_bytes ({encoded_len} > {active.max_json_bytes})."
        )
    return payload


def deserialize_assertion_meta(
    raw: Mapping[str, Any],
    *,
    limits: AssertionMetaLimits | None = None,
) -> AssertionMetadataSidecar:
    """Strictly validate, check integrity digest, and deserialize a sidecar mapping."""
    active = limits or AssertionMetaLimits()
    if not isinstance(raw, Mapping):
        raise ValueError("AssertionMetadataSidecar payload must be a mapping.")
    _check_keys(raw, _ALLOWED_TOP_LEVEL_KEYS, "AssertionMetadataSidecar")
    ver = raw.get("schema_version")
    if ver != ASSERTION_META_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported AssertionMetadataSidecar schema_version {ver!r}; "
            f"expected {ASSERTION_META_SCHEMA_VERSION!r}."
        )
    encoded_len = len(json.dumps(dict(raw), sort_keys=True, separators=(",", ":")).encode("utf-8"))
    if encoded_len > active.max_json_bytes:
        raise ValueError("AssertionMetadataSidecar payload exceeds max_json_bytes.")

    raw_hashes = raw.get("spec_hashes")
    if not isinstance(raw_hashes, (list, tuple)) or len(raw_hashes) != 2:
        raise ValueError("spec_hashes must be a 2-element list of SHA-256 hex digests.")
    raw_assertions = raw.get("assertions", ())
    raw_seqs = raw.get("sequence_summaries", ())
    if not isinstance(raw_assertions, (list, tuple)) or len(raw_assertions) > active.max_assertions:
        raise ValueError("assertions is invalid or exceeds max_assertions.")
    if not isinstance(raw_seqs, (list, tuple)) or len(raw_seqs) > active.max_sequences:
        raise ValueError("sequence_summaries is invalid or exceeds max_sequences.")

    sidecar = AssertionMetadataSidecar(
        schema_version=ASSERTION_META_SCHEMA_VERSION,
        run_id=_req_str("run_id", raw.get("run_id")),
        workflow_id=_req_str("workflow_id", raw.get("workflow_id")),
        spec_id=_req_str("spec_id", raw.get("spec_id")),
        spec_hashes=(
            _req_sha256("spec_hashes[0]", raw_hashes[0]),
            _req_sha256("spec_hashes[1]", raw_hashes[1]),
        ),
        assertions=tuple(PersistedAssertionMeta.from_dict(a) for a in raw_assertions),
        sequence_summaries=tuple(
            SequenceExecutionSummary.from_dict(s, max_steps=active.max_steps_per_sequence)
            for s in raw_seqs
        ),
    )
    expected_sha = _req_sha256("content_sha256", raw.get("content_sha256"))
    if expected_sha != sidecar.content_sha256():
        raise ValueError("AssertionMetadataSidecar integrity mismatch: content_sha256.")
    return sidecar


def loads_assertion_meta_json(
    text: str,
    *,
    limits: AssertionMetaLimits | None = None,
) -> AssertionMetadataSidecar:
    """Parse JSON strictly rejecting duplicate keys and oversized payloads."""
    active = limits or AssertionMetaLimits()
    if not isinstance(text, str):
        raise ValueError("AssertionMetadataSidecar JSON input must be a string.")
    if len(text.encode("utf-8")) > active.max_json_bytes:
        raise ValueError("AssertionMetadataSidecar JSON text exceeds max_json_bytes.")
    try:
        raw = json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed AssertionMetadataSidecar JSON: {exc}") from exc
    return deserialize_assertion_meta(raw, limits=active)


_META_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.assertion_meta\.json$")


def validate_assertion_meta_ref(ref: str) -> str:
    """Strictly validate a RunRecord ``assertion_meta_ref`` filename."""
    if not isinstance(ref, str) or not ref:
        raise ValueError("assertion_meta_ref must be a non-empty string.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ref):
        raise ValueError("assertion_meta_ref must not contain control characters.")
    if "/" in ref or "\\" in ref or ".." in ref or ":" in ref:
        raise ValueError("assertion_meta_ref must be a single safe filename without separators or '..'.")
    if not _META_REF_RE.match(ref):
        raise ValueError(
            f"Invalid assertion_meta_ref {ref!r}: expected '<run_name>.assertion_meta.json'."
        )
    return ref


def _expected_value_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (list, tuple)):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return type(value).__name__


def _expected_summary(expected: Any, kind: AssertionKind) -> ExpectedValueSummary:
    vtype = _expected_value_type(expected)
    op = expected.get("op") if isinstance(expected, Mapping) and isinstance(expected.get("op"), str) else None
    is_null = expected is None
    is_short = kind is AssertionKind.BODY_CONTAINS and isinstance(expected, str) and len(expected.strip()) <= 2
    return ExpectedValueSummary(
        value_type=vtype,
        op=op,
        is_null=is_null,
        is_short_literal=is_short,
        expected_sha256=compute_expected_sha256(expected),
    )


def recompute_assertion_strength(meta: PersistedAssertionMeta) -> AssertionStrength:
    """Deterministically recompute assertion strength from persisted metadata."""
    kind = meta.kind
    es = meta.expected_summary
    if kind in {AssertionKind.HTTP_STATUS, AssertionKind.JSON_FIELD_EXISTS, AssertionKind.EXTRACTED_VAR_EXISTS}:
        return AssertionStrength.WEAK
    if kind is AssertionKind.BODY_CONTAINS:
        return AssertionStrength.WEAK if es.is_short_literal else AssertionStrength.MODERATE
    if kind in {
        AssertionKind.JSON_FIELD_NOT_EMPTY,
        AssertionKind.JSON_FIELD_TYPE,
        AssertionKind.JSON_FIELD_NOT_EQUALS,
        AssertionKind.LIST_LENGTH,
        AssertionKind.RESPONSE_HEADER_EQUALS,
    }:
        return AssertionStrength.MODERATE
    if kind is AssertionKind.JSON_FIELD_EQUALS:
        return AssertionStrength.MODERATE if es.is_null else AssertionStrength.STRONG
    if kind is AssertionKind.NUMERIC_COMPARE:
        return AssertionStrength.STRONG
    if kind is AssertionKind.STATE_DELTA_CHECK:
        return AssertionStrength.STRONG if es.op in {"incremented", "decremented"} else AssertionStrength.MODERATE
    return AssertionStrength.WEAK


def verify_persisted_assertion_strengths(sidecar: AssertionMetadataSidecar) -> None:
    """Raise ValueError if any persisted assertion strength disagrees with M18 rules."""
    for meta in sidecar.assertions:
        expected = recompute_assertion_strength(meta)
        if meta.strength is not expected:
            raise ValueError(
                f"Inconsistent stored strength for assertion {meta.assertion_id!r}: "
                f"stored={meta.strength.value!r}, expected={expected.value!r}."
            )


def build_assertion_meta_sidecar(
    *,
    run_id: str,
    workflow_id: str,
    spec_id: str,
    spec_hashes: tuple[str, str],
    oracle_mapping: Any,
    verification_report: Any,
    sequence_summaries: tuple[SequenceExecutionSummary, ...] = (),
) -> AssertionMetadataSidecar:
    """Build a compact AssertionMetadataSidecar from live M4 evaluation outputs."""
    from featureguard.coverage.assertion_quality import classify_assertion_strength

    assertions_by_id: dict[str, Any] = {}
    for binding in oracle_mapping.bindings:
        for ast in (*binding.setup_assertions, *binding.target_assertions):
            assertions_by_id[ast.assertion_id] = ast
    for gbind in oracle_mapping.global_invariant_bindings:
        for ast in gbind.assertions:
            assertions_by_id[ast.assertion_id] = ast

    results_by_id: dict[str, Any] = {}
    for rr in verification_report.requirement_results:
        for ar in (*rr.setup_assertion_results, *rr.target_assertion_results):
            results_by_id[ar.assertion_id] = ar
        for inv in rr.invariant_results:
            for ar in inv.assertion_results:
                results_by_id[ar.assertion_id] = ar
    for inv in verification_report.global_invariant_results:
        for ar in inv.assertion_results:
            results_by_id[ar.assertion_id] = ar

    entries: list[PersistedAssertionMeta] = []
    for aid in sorted(results_by_id.keys()):
        ar = results_by_id[aid]
        ast = assertions_by_id.get(aid)
        if ast is None:
            continue
        asm = classify_assertion_strength(ast)
        entries.append(
            PersistedAssertionMeta(
                assertion_id=ast.assertion_id,
                requirement_id=ast.requirement_id,
                invariant_id=ast.invariant_id,
                claim_ref=ast.claim_ref,
                sequence_id=ast.sequence_id,
                step_id=ast.step_id,
                kind=ast.kind,
                json_path=ast.json_path,
                var_name=ast.var_name,
                header_name=ast.header_name,
                baseline_step_id=ast.baseline_step_id,
                expected_summary=_expected_summary(ast.expected, ast.kind),
                verdict=ar.verdict,
                redacted_placeholder_observed=bool(ar.redacted_placeholder_observed),
                strength=asm.strength,
            )
        )

    ordered_seqs = tuple(sorted(sequence_summaries, key=lambda s: s.sequence_id))
    return AssertionMetadataSidecar(
        schema_version=ASSERTION_META_SCHEMA_VERSION,
        run_id=run_id,
        workflow_id=workflow_id,
        spec_id=spec_id,
        spec_hashes=spec_hashes,
        assertions=tuple(entries),
        sequence_summaries=ordered_seqs,
    )
