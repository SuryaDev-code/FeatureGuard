"""Immutable M20 -> M6 binding mapping models and strict validation (M22.1).

Models, canonical SHA-256 serialization, and fail-closed validation only.
No file I/O, no service logic, no CLI, no matching, no ActionBinding creation,
and no network access.

Security & Integrity Notes:
    - All records are deeply immutable (frozen dataclasses + MappingProxyType + tuples).
    - Reviewer identifiers are attribution metadata, not cryptographic auth.
    - Sensitive headers must use ``{{placeholder}}`` (matching
      ``services/serialization.py``); plaintext secrets are rejected.
    - Canonical JSON output and ``content_sha256`` are independent of input order.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import hashlib
import json
import re
from types import MappingProxyType
from typing import Any

from featureguard.contracts.import_bundle import FORBIDDEN_SECRET_KEYS

BINDING_MAPPING_SCHEMA_VERSION = "1.0"
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_PLACEHOLDER_TOKEN_RE = re.compile(r"\{\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}\}")
_PLACEHOLDER_HEADER_RE = re.compile(
    r"(?:Bearer\s+)?\{\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}\}", re.IGNORECASE
)
_PATH_LITERAL_RE = re.compile(r"[A-Za-z0-9._~-]+")
_SENSITIVE_HEADER_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
    }
)
_SENSITIVE_QUERY_KEYS = FORBIDDEN_SECRET_KEYS | frozenset(
    {"token", "apikey", "api-key", "x-api-key"}
)

_RECORD_KEYS = frozenset(
    {
        "schema_version",
        "candidate_id",
        "candidate_version",
        "transitions_sha256",
        "import_name",
        "import_content_sha256",
        "contract_id",
        "contract_sha256",
        "reviewer_id",
        "reviewed_at",
        "decisions",
        "content_sha256",
    }
)
_DECISION_KEYS = frozenset(
    {
        "transition_id",
        "decision",
        "operation_id",
        "payload_draft_id",
        "path_params",
        "query_params",
        "headers",
        "extract_vars",
    }
)


class MappingDecisionKind(StrEnum):
    """Explicit human mapping decision for a single M6 transition."""

    MAPPED = "mapped"
    UNMAPPED = "unmapped"


def _req_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value.strip()


def _req_opt_str(name: str, value: object) -> str | None:
    if value is None:
        return None
    return _req_str(name, value)


def _req_sha256(name: str, value: object) -> str:
    if not isinstance(value, str) or _SHA256_HEX_RE.fullmatch(value) is None:
        raise ValueError(f"{name} must be a 64-character lowercase hex SHA-256.")
    return value


def _req_pos_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    return value


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _check_stray_braces(field_name: str, key: str, value: str) -> None:
    scrubbed = _PLACEHOLDER_TOKEN_RE.sub("", value)
    if "{" in scrubbed or "}" in scrubbed:
        raise ValueError(
            f"{field_name}[{key!r}] contains invalid brace or placeholder syntax; "
            "use '{{name}}' or '{{env:NAME}}'."
        )


def _freeze_str_map(name: str, value: object) -> Mapping[str, str]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be a mapping of string keys to string values.")
    out: dict[str, str] = {}
    for k in sorted(value.keys(), key=str):
        v = value[k]
        if not isinstance(k, str) or not k:
            raise ValueError(f"{name} keys must be non-empty strings.")
        if k != k.strip():
            raise ValueError(f"{name} key must not have leading or trailing whitespace.")
        if not isinstance(v, str):
            raise ValueError(f"{name}[{k!r}] must be a string.")
        out[k] = v
    return MappingProxyType(out)


def _validate_path_param_value(key: str, value: str) -> None:
    if not value:
        raise ValueError(f"path_params[{key!r}] must be non-empty.")
    if _PLACEHOLDER_TOKEN_RE.fullmatch(value) is not None:
        return
    if _PATH_LITERAL_RE.fullmatch(value) is None:
        raise ValueError(
            f"path_params[{key!r}] must be '{{{{name}}}}', '{{{{env:NAME}}}}', "
            "or a literal matching [A-Za-z0-9._~-]+."
        )
    if value in {".", ".."} or ".." in value:
        raise ValueError(f"path_params[{key!r}] must not be a dot segment or traversal sequence.")
    if value == "TODO":
        raise ValueError(f"path_params[{key!r}] must not be a reserved placeholder.")


def _validate_headers(headers: Mapping[str, str]) -> None:
    seen_lower: set[str] = set()
    for k, v in headers.items():
        if _has_control_chars(k) or _has_control_chars(v):
            raise ValueError(f"headers[{k!r}] name and value must not contain control characters.")
        k_low = k.lower()
        if k_low in seen_lower:
            raise ValueError(f"Duplicate header name differing only by case: {k!r}.")
        seen_lower.add(k_low)
        _check_stray_braces("headers", k, v)
        if k_low in _SENSITIVE_HEADER_KEYS:
            if _PLACEHOLDER_HEADER_RE.fullmatch(v.strip()) is None:
                raise ValueError(
                    f"Sensitive header {k!r} must use a '{{{{var}}}}' placeholder; "
                    "plaintext secret values are forbidden."
                )


def _validate_query_params(query_params: Mapping[str, str]) -> None:
    for k, v in query_params.items():
        if _has_control_chars(k) or _has_control_chars(v):
            raise ValueError(
                f"query_params[{k!r}] name and value must not contain control characters."
            )
        _check_stray_braces("query_params", k, v)
        if k.lower() in _SENSITIVE_QUERY_KEYS:
            if _PLACEHOLDER_TOKEN_RE.fullmatch(v.strip()) is None:
                raise ValueError(
                    f"Sensitive query parameter {k!r} must use a '{{{{var}}}}' placeholder; "
                    "plaintext secret values are forbidden."
                )


def _validate_extract_vars(extract_vars: Mapping[str, str]) -> None:
    for k, v in extract_vars.items():
        if _has_control_chars(k) or _has_control_chars(v):
            raise ValueError(
                f"extract_vars[{k!r}] name and expression must not contain control characters."
            )


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class MappingDecision:
    """Immutable explicit human mapping decision for a single transition."""

    transition_id: str
    decision: MappingDecisionKind
    operation_id: str | None = None
    payload_draft_id: str | None = None
    path_params: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    query_params: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    headers: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    extract_vars: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        object.__setattr__(self, "transition_id", _req_str("transition_id", self.transition_id))
        if not isinstance(self.decision, MappingDecisionKind):
            raise ValueError("decision must be a MappingDecisionKind ('mapped' or 'unmapped').")
        object.__setattr__(self, "operation_id", _req_opt_str("operation_id", self.operation_id))
        object.__setattr__(
            self, "payload_draft_id", _req_opt_str("payload_draft_id", self.payload_draft_id)
        )
        p_params = _freeze_str_map("path_params", self.path_params)
        q_params = _freeze_str_map("query_params", self.query_params)
        hdrs = _freeze_str_map("headers", self.headers)
        ext_vars = _freeze_str_map("extract_vars", self.extract_vars)

        if self.decision is MappingDecisionKind.MAPPED:
            if self.operation_id is None:
                raise ValueError("operation_id is required when decision is 'mapped'.")
            for pk, pv in p_params.items():
                _validate_path_param_value(pk, pv)
            _validate_query_params(q_params)
            _validate_headers(hdrs)
            _validate_extract_vars(ext_vars)
        else:
            if (
                self.operation_id is not None
                or self.payload_draft_id is not None
                or p_params
                or q_params
                or hdrs
                or ext_vars
            ):
                raise ValueError(
                    "UNMAPPED decision must not carry operation_id, payload_draft_id, "
                    "path_params, query_params, headers, or extract_vars."
                )

        object.__setattr__(self, "path_params", p_params)
        object.__setattr__(self, "query_params", q_params)
        object.__setattr__(self, "headers", hdrs)
        object.__setattr__(self, "extract_vars", ext_vars)

    def to_dict(self) -> dict[str, Any]:
        return {
            "transition_id": self.transition_id,
            "decision": self.decision.value,
            "operation_id": self.operation_id,
            "payload_draft_id": self.payload_draft_id,
            "path_params": {k: self.path_params[k] for k in sorted(self.path_params)},
            "query_params": {k: self.query_params[k] for k in sorted(self.query_params)},
            "headers": {k: self.headers[k] for k in sorted(self.headers)},
            "extract_vars": {k: self.extract_vars[k] for k in sorted(self.extract_vars)},
        }


@dataclass(frozen=True)
class BindingMappingRecord:
    """Immutable human-reviewed M20->M6 mapping record bound to exact SHA-256 digests."""

    candidate_id: str
    candidate_version: int
    transitions_sha256: str
    import_name: str
    import_content_sha256: str
    contract_id: str
    contract_sha256: str
    reviewer_id: str
    reviewed_at: datetime
    decisions: tuple[MappingDecision, ...]
    schema_version: str = BINDING_MAPPING_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != BINDING_MAPPING_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported binding mapping schema_version {self.schema_version!r}."
            )
        object.__setattr__(self, "candidate_id", _req_str("candidate_id", self.candidate_id))
        object.__setattr__(
            self, "candidate_version", _req_pos_int("candidate_version", self.candidate_version)
        )
        object.__setattr__(
            self, "transitions_sha256", _req_sha256("transitions_sha256", self.transitions_sha256)
        )
        object.__setattr__(self, "import_name", _req_str("import_name", self.import_name))
        object.__setattr__(
            self,
            "import_content_sha256",
            _req_sha256("import_content_sha256", self.import_content_sha256),
        )
        object.__setattr__(self, "contract_id", _req_str("contract_id", self.contract_id))
        object.__setattr__(
            self, "contract_sha256", _req_sha256("contract_sha256", self.contract_sha256)
        )
        object.__setattr__(self, "reviewer_id", _req_str("reviewer_id", self.reviewer_id))
        if not isinstance(self.reviewed_at, datetime) or self.reviewed_at.tzinfo is None:
            raise ValueError("reviewed_at must be a timezone-aware datetime.")
        if not isinstance(self.decisions, Sequence) or isinstance(self.decisions, (str, bytes)):
            raise ValueError("decisions must be a sequence of MappingDecision.")
        if len(self.decisions) == 0:
            raise ValueError("decisions must not be empty.")

        seen: set[str] = set()
        normalized: list[MappingDecision] = []
        for dec in self.decisions:
            if not isinstance(dec, MappingDecision):
                raise ValueError("decisions entries must be MappingDecision instances.")
            if dec.transition_id in seen:
                raise ValueError(f"Duplicate mapping decision for transition_id {dec.transition_id!r}.")
            seen.add(dec.transition_id)
            normalized.append(dec)

        normalized.sort(key=lambda d: d.transition_id)
        object.__setattr__(self, "decisions", tuple(normalized))

    def _canonical_body(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "candidate_id": self.candidate_id,
            "candidate_version": self.candidate_version,
            "transitions_sha256": self.transitions_sha256,
            "import_name": self.import_name,
            "import_content_sha256": self.import_content_sha256,
            "contract_id": self.contract_id,
            "contract_sha256": self.contract_sha256,
            "reviewer_id": self.reviewer_id,
            "reviewed_at": self.reviewed_at.astimezone(timezone.utc).isoformat(),
            "decisions": [d.to_dict() for d in self.decisions],
        }

    def content_sha256(self) -> str:
        return _canonical_sha256(self._canonical_body())

    def to_dict(self) -> dict[str, Any]:
        body = self._canonical_body()
        body["content_sha256"] = self.content_sha256()
        return body


def serialize_binding_mapping(record: BindingMappingRecord) -> dict[str, Any]:
    return record.to_dict()


def deserialize_binding_mapping(payload: Mapping[str, Any]) -> BindingMappingRecord:
    if not isinstance(payload, Mapping):
        raise ValueError("Binding mapping payload must be a mapping.")
    unknown = set(payload.keys()) - _RECORD_KEYS
    if unknown:
        raise ValueError(f"Unknown field(s) in binding mapping record: {sorted(unknown)}.")

    raw_decisions = payload.get("decisions")
    if not isinstance(raw_decisions, Sequence) or isinstance(raw_decisions, (str, bytes)):
        raise ValueError("decisions must be a sequence.")

    parsed_decisions: list[MappingDecision] = []
    for entry in raw_decisions:
        if not isinstance(entry, Mapping):
            raise ValueError("Each decision entry must be a mapping.")
        d_unknown = set(entry.keys()) - _DECISION_KEYS
        if d_unknown:
            raise ValueError(f"Unknown field(s) in mapping decision: {sorted(d_unknown)}.")
        raw_dec = entry.get("decision")
        if raw_dec not in {"mapped", "unmapped"}:
            raise ValueError(f"Invalid decision value {raw_dec!r}; expected 'mapped' or 'unmapped'.")
        parsed_decisions.append(
            MappingDecision(
                transition_id=entry.get("transition_id", ""),
                decision=MappingDecisionKind(raw_dec),
                operation_id=entry.get("operation_id"),
                payload_draft_id=entry.get("payload_draft_id"),
                path_params=entry.get("path_params", {}),
                query_params=entry.get("query_params", {}),
                headers=entry.get("headers", {}),
                extract_vars=entry.get("extract_vars", {}),
            )
        )

    raw_ts = _req_str("reviewed_at", payload.get("reviewed_at"))
    try:
        dt = datetime.fromisoformat(raw_ts)
    except ValueError as exc:
        raise ValueError(f"Invalid reviewed_at ISO timestamp: {raw_ts!r}.") from exc
    if dt.tzinfo is None:
        raise ValueError("reviewed_at must include timezone offset.")

    record = BindingMappingRecord(
        candidate_id=payload.get("candidate_id", ""),
        candidate_version=payload.get("candidate_version", 0),
        transitions_sha256=payload.get("transitions_sha256", ""),
        import_name=payload.get("import_name", ""),
        import_content_sha256=payload.get("import_content_sha256", ""),
        contract_id=payload.get("contract_id", ""),
        contract_sha256=payload.get("contract_sha256", ""),
        reviewer_id=payload.get("reviewer_id", ""),
        reviewed_at=dt,
        decisions=tuple(parsed_decisions),
        schema_version=payload.get("schema_version", ""),
    )

    stored_sha = _req_sha256("content_sha256", payload.get("content_sha256"))
    if record.content_sha256() != stored_sha:
        raise ValueError("Binding mapping content_sha256 mismatch (corrupted or tampered).")
    return record
