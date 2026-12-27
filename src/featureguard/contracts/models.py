"""Immutable, framework-independent OpenAPI contract models (M20.3).

Security & YAML notes for M20.4 parser implementation:
    - ``yaml.safe_load`` alone is NOT sufficient: M20.4 must additionally enforce
      duplicate-key rejection, alias/anchor expansion limits (``max_yaml_aliases``),
      nesting-depth limits (``max_nesting_depth``), and zero arbitrary object tags.
    - No raw secret-bearing OpenAPI ``example`` / ``examples`` values are modeled.
    - Canonical ``content_sha256`` detects accidental corruption or drift; it is
      not cryptographic authentication against local attackers.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
import hashlib
import json
import math
import re
from typing import Any

from featureguard.contracts.config import ContractLimits

CONTRACT_SCHEMA_VERSION = "1.0"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_JSON_TYPES = frozenset({"string", "integer", "number", "boolean", "array", "object", "null"})

_CONTRACT_KEYS = frozenset(
    {
        "schema_version",
        "contract_id",
        "openapi_version",
        "title",
        "version",
        "source_format",
        "operations",
        "schemas",
        "security_schemes",
        "issues",
        "content_sha256",
    }
)


class ParameterLocation(StrEnum):
    PATH = "path"
    QUERY = "query"
    HEADER = "header"
    COOKIE = "cookie"


class SecuritySchemeType(StrEnum):
    HTTP = "http"
    API_KEY = "apiKey"
    OAUTH2 = "oauth2"
    OPEN_ID_CONNECT = "openIdConnect"


class ContractIssueSeverity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    UNSUPPORTED = "unsupported"
    ERROR = "error"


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
        raise ValueError(f"{name} must be a 64-character lowercase hex SHA-256.")
    return value


def _req_opt_num(name: str, value: object) -> int | float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite int or float (not bool).")
    return value


def _req_opt_nonneg_int(name: str, value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer (not bool).")
    return value


def _check_keys(raw: Mapping[str, Any], allowed: frozenset[str], label: str) -> None:
    unknown = set(raw.keys()) - allowed
    if unknown:
        raise ValueError(f"Unknown field(s) in {label}: {sorted(unknown)}.")


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key {k!r} is not allowed.")
        out[k] = v
    return out


def compute_operation_id(method: str, path: str) -> str:
    """Compute a stable deterministic operation ID from HTTP method and path."""
    norm_method = _req_str("method", method).upper()
    norm_path = _req_str("path", path)
    digest = hashlib.sha256(f"{norm_method}|{norm_path}".encode("utf-8")).hexdigest()[:12]
    return f"op-{digest}"


@dataclass(frozen=True)
class ContractIssue:
    """Diagnostic warning, error, or unsupported-feature marker."""

    code: str
    severity: ContractIssueSeverity
    location: str
    message: str

    def __post_init__(self) -> None:
        _req_str("code", self.code)
        if not isinstance(self.severity, ContractIssueSeverity):
            raise ValueError("severity must be a ContractIssueSeverity.")
        _req_str("location", self.location)
        _req_str("message", self.message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity.value,
            "location": self.location,
            "message": self.message,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ContractIssue:
        _check_keys(raw, frozenset({"code", "severity", "location", "message"}), "ContractIssue")
        return cls(
            code=_req_str("code", raw.get("code")),
            severity=ContractIssueSeverity(str(raw.get("severity", ""))),
            location=_req_str("location", raw.get("location")),
            message=_req_str("message", raw.get("message")),
        )


@dataclass(frozen=True)
class DraftProvenance:
    """Traceability provenance linking future synthesized drafts back to a contract."""

    contract_id: str
    contract_sha256: str
    operation_id: str
    schema_location: str
    generator_version: str = CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _req_str("contract_id", self.contract_id)
        _req_sha256("contract_sha256", self.contract_sha256)
        _req_str("operation_id", self.operation_id)
        _req_str("schema_location", self.schema_location)
        _req_str("generator_version", self.generator_version)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "contract_sha256": self.contract_sha256,
            "operation_id": self.operation_id,
            "schema_location": self.schema_location,
            "generator_version": self.generator_version,
        }


@dataclass(frozen=True)
class NormalizedSchema:
    """Framework-independent normalized JSON Schema subset (OpenAPI 3.0.x & 3.1.x)."""

    json_types: tuple[str, ...] = ()
    nullable: bool = False
    required: tuple[str, ...] = ()
    properties: tuple[tuple[str, NormalizedSchema], ...] = ()
    items: NormalizedSchema | None = None
    enum_values: tuple[Any, ...] = ()
    minimum: int | float | None = None
    maximum: int | float | None = None
    exclusive_minimum: int | float | None = None
    exclusive_maximum: int | float | None = None
    min_length: int | None = None
    max_length: int | None = None
    min_items: int | None = None
    max_items: int | None = None
    pattern: str | None = None
    format: str | None = None
    composition_kind: str | None = None
    composition_refs: tuple[str, ...] = ()
    ref_name: str | None = None
    is_circular: bool = False

    def __post_init__(self) -> None:
        for t in self.json_types:
            if t not in _JSON_TYPES:
                raise ValueError(f"Invalid JSON type {t!r}.")
        if not isinstance(self.nullable, bool):
            raise ValueError("nullable must be a boolean.")
        if not isinstance(self.is_circular, bool):
            raise ValueError("is_circular must be a boolean.")
        _req_opt_num("minimum", self.minimum)
        _req_opt_num("maximum", self.maximum)
        _req_opt_num("exclusive_minimum", self.exclusive_minimum)
        _req_opt_num("exclusive_maximum", self.exclusive_maximum)
        _req_opt_nonneg_int("min_length", self.min_length)
        _req_opt_nonneg_int("max_length", self.max_length)
        _req_opt_nonneg_int("min_items", self.min_items)
        _req_opt_nonneg_int("max_items", self.max_items)
        if self.composition_kind is not None and self.composition_kind not in {"allOf", "oneOf", "anyOf"}:
            raise ValueError("composition_kind must be 'allOf', 'oneOf', or 'anyOf'.")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "json_types": list(self.json_types),
            "nullable": self.nullable,
            "required": list(self.required),
            "properties": {k: v.to_dict() for k, v in sorted(self.properties)},
            "items": self.items.to_dict() if self.items is not None else None,
            "enum_values": list(self.enum_values),
            "minimum": self.minimum,
            "maximum": self.maximum,
            "min_length": self.min_length,
            "max_length": self.max_length,
            "min_items": self.min_items,
            "max_items": self.max_items,
            "pattern": self.pattern,
            "format": self.format,
            "composition_kind": self.composition_kind,
            "composition_refs": list(self.composition_refs),
            "ref_name": self.ref_name,
            "is_circular": self.is_circular,
        }
        # Omit absent exclusive bounds to preserve exact M20.3 serialized shape & hashes
        if self.exclusive_minimum is not None:
            out["exclusive_minimum"] = self.exclusive_minimum
        if self.exclusive_maximum is not None:
            out["exclusive_maximum"] = self.exclusive_maximum
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> NormalizedSchema:
        if not isinstance(raw, Mapping):
            raise ValueError("NormalizedSchema must be a mapping.")
        allowed = frozenset(
            {
                "json_types", "nullable", "required", "properties", "items",
                "enum_values", "minimum", "maximum", "exclusive_minimum", "exclusive_maximum",
                "min_length", "max_length",
                "min_items", "max_items", "pattern", "format",
                "composition_kind", "composition_refs", "ref_name", "is_circular",
            }
        )
        _check_keys(raw, allowed, "NormalizedSchema")
        props_raw = raw.get("properties", {})
        if not isinstance(props_raw, Mapping):
            raise ValueError("properties must be a mapping.")
        items_raw = raw.get("items")
        return cls(
            json_types=tuple(str(t) for t in raw.get("json_types", ())),
            nullable=bool(raw.get("nullable", False)),
            required=tuple(str(r) for r in raw.get("required", ())),
            properties=tuple(
                (str(k), NormalizedSchema.from_dict(v)) for k, v in sorted(props_raw.items())
            ),
            items=NormalizedSchema.from_dict(items_raw) if items_raw is not None else None,
            enum_values=tuple(raw.get("enum_values", ())),
            minimum=raw.get("minimum"),
            maximum=raw.get("maximum"),
            exclusive_minimum=raw.get("exclusive_minimum"),
            exclusive_maximum=raw.get("exclusive_maximum"),
            min_length=raw.get("min_length"),
            max_length=raw.get("max_length"),
            min_items=raw.get("min_items"),
            max_items=raw.get("max_items"),
            pattern=raw.get("pattern"),
            format=raw.get("format"),
            composition_kind=raw.get("composition_kind"),
            composition_refs=tuple(str(r) for r in raw.get("composition_refs", ())),
            ref_name=raw.get("ref_name"),
            is_circular=bool(raw.get("is_circular", False)),
        )


@dataclass(frozen=True)
class ContractParameter:
    name: str
    location: ParameterLocation
    required: bool = False
    schema: NormalizedSchema | None = None

    def __post_init__(self) -> None:
        _req_str("name", self.name)
        if not isinstance(self.location, ParameterLocation):
            raise ValueError("location must be a ParameterLocation.")
        if not isinstance(self.required, bool):
            raise ValueError("required must be a boolean.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "location": self.location.value,
            "required": self.required,
            "schema": self.schema.to_dict() if self.schema is not None else None,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ContractParameter:
        _check_keys(raw, frozenset({"name", "location", "required", "schema"}), "ContractParameter")
        sc = raw.get("schema")
        return cls(
            name=_req_str("name", raw.get("name")),
            location=ParameterLocation(str(raw.get("location", ""))),
            required=bool(raw.get("required", False)),
            schema=NormalizedSchema.from_dict(sc) if sc is not None else None,
        )


@dataclass(frozen=True)
class ContractResponse:
    status_code: str
    content_type: str | None = None
    schema: NormalizedSchema | None = None

    def __post_init__(self) -> None:
        _req_str("status_code", self.status_code)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "content_type": self.content_type,
            "schema": self.schema.to_dict() if self.schema is not None else None,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ContractResponse:
        _check_keys(raw, frozenset({"status_code", "content_type", "schema"}), "ContractResponse")
        sc = raw.get("schema")
        return cls(
            status_code=_req_str("status_code", raw.get("status_code")),
            content_type=raw.get("content_type"),
            schema=NormalizedSchema.from_dict(sc) if sc is not None else None,
        )


_API_KEY_LOCATIONS = frozenset({"header", "query", "cookie"})


@dataclass(frozen=True)
class ContractSecurityScheme:
    name: str
    scheme_type: SecuritySchemeType
    http_scheme: str | None = None
    header_or_param_name: str | None = None
    location: str | None = None

    def __post_init__(self) -> None:
        _req_str("name", self.name)
        if not isinstance(self.scheme_type, SecuritySchemeType):
            raise ValueError("scheme_type must be a SecuritySchemeType.")
        if self.location is not None and self.location not in _API_KEY_LOCATIONS:
            raise ValueError(
                f"location must be one of {sorted(_API_KEY_LOCATIONS)} or None."
            )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "scheme_type": self.scheme_type.value,
            "http_scheme": self.http_scheme,
            "header_or_param_name": self.header_or_param_name,
        }
        if self.location is not None:
            out["location"] = self.location
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ContractSecurityScheme:
        _check_keys(
            raw,
            frozenset({"name", "scheme_type", "http_scheme", "header_or_param_name", "location"}),
            "ContractSecurityScheme",
        )
        return cls(
            name=_req_str("name", raw.get("name")),
            scheme_type=SecuritySchemeType(str(raw.get("scheme_type", ""))),
            http_scheme=raw.get("http_scheme"),
            header_or_param_name=raw.get("header_or_param_name"),
            location=raw.get("location"),
        )


@dataclass(frozen=True)
class ContractOperation:
    operation_id: str
    method: str
    path: str
    summary: str | None = None
    tags: tuple[str, ...] = ()
    parameters: tuple[ContractParameter, ...] = ()
    request_content_type: str | None = None
    request_schema: NormalizedSchema | None = None
    responses: tuple[ContractResponse, ...] = ()
    security_schemes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _req_str("operation_id", self.operation_id)
        if self.method.upper() not in _HTTP_METHODS:
            raise ValueError(f"Unsupported HTTP method {self.method!r}.")
        _req_str("path", self.path)
        object.__setattr__(self, "method", self.method.upper())

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "method": self.method,
            "path": self.path,
            "summary": self.summary,
            "tags": list(self.tags),
            "parameters": [p.to_dict() for p in self.parameters],
            "request_content_type": self.request_content_type,
            "request_schema": self.request_schema.to_dict() if self.request_schema is not None else None,
            "responses": [r.to_dict() for r in self.responses],
            "security_schemes": list(self.security_schemes),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ContractOperation:
        allowed = frozenset(
            {
                "operation_id", "method", "path", "summary", "tags", "parameters",
                "request_content_type", "request_schema", "responses", "security_schemes",
            }
        )
        _check_keys(raw, allowed, "ContractOperation")
        req_sc = raw.get("request_schema")
        return cls(
            operation_id=_req_str("operation_id", raw.get("operation_id")),
            method=_req_str("method", raw.get("method")),
            path=_req_str("path", raw.get("path")),
            summary=raw.get("summary"),
            tags=tuple(str(t) for t in raw.get("tags", ())),
            parameters=tuple(ContractParameter.from_dict(p) for p in raw.get("parameters", ())),
            request_content_type=raw.get("request_content_type"),
            request_schema=NormalizedSchema.from_dict(req_sc) if req_sc is not None else None,
            responses=tuple(ContractResponse.from_dict(r) for r in raw.get("responses", ())),
            security_schemes=tuple(str(s) for s in raw.get("security_schemes", ())),
        )


@dataclass(frozen=True)
class OpenAPIContract:
    schema_version: str
    contract_id: str
    openapi_version: str
    title: str
    version: str
    source_format: str
    operations: tuple[ContractOperation, ...] = ()
    schemas: tuple[tuple[str, NormalizedSchema], ...] = ()
    security_schemes: tuple[ContractSecurityScheme, ...] = ()
    issues: tuple[ContractIssue, ...] = ()

    def __post_init__(self) -> None:
        if self.schema_version != CONTRACT_SCHEMA_VERSION:
            raise ValueError(f"Unsupported schema_version {self.schema_version!r}.")
        _req_str("contract_id", self.contract_id)
        _req_str("openapi_version", self.openapi_version)
        _req_str("title", self.title)
        _req_str("version", self.version)
        if self.source_format not in {"json", "yaml"}:
            raise ValueError("source_format must be 'json' or 'yaml'.")

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "contract_id": self.contract_id,
            "openapi_version": self.openapi_version,
            "title": self.title,
            "version": self.version,
            "source_format": self.source_format,
            "operations": [op.to_dict() for op in sorted(self.operations, key=lambda o: o.operation_id)],
            "schemas": {k: v.to_dict() for k, v in sorted(self.schemas)},
            "security_schemes": [s.to_dict() for s in sorted(self.security_schemes, key=lambda s: s.name)],
            "issues": [i.to_dict() for i in self.issues],
        }

    def content_sha256(self) -> str:
        return _canonical_sha256(self.canonical_payload())

    def to_dict(self) -> dict[str, Any]:
        data = self.canonical_payload()
        data["content_sha256"] = self.content_sha256()
        return data


def serialize_contract(
    contract: OpenAPIContract,
    *,
    limits: ContractLimits | None = None,
) -> dict[str, Any]:
    active = limits or ContractLimits()
    if len(contract.operations) > active.max_operations:
        raise ValueError("OpenAPIContract exceeds max_operations limit.")
    if len(contract.schemas) > active.max_schemas:
        raise ValueError("OpenAPIContract exceeds max_schemas limit.")
    if len(contract.issues) > active.max_issues:
        raise ValueError("OpenAPIContract exceeds max_issues limit.")
    payload = contract.to_dict()
    encoded_len = len(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    if encoded_len > active.max_document_bytes:
        raise ValueError("Serialized OpenAPIContract exceeds max_document_bytes.")
    return payload


def deserialize_contract(
    raw: Mapping[str, Any],
    *,
    limits: ContractLimits | None = None,
) -> OpenAPIContract:
    active = limits or ContractLimits()
    if not isinstance(raw, Mapping):
        raise ValueError("OpenAPIContract payload must be a mapping.")
    _check_keys(raw, _CONTRACT_KEYS, "OpenAPIContract")
    ver = raw.get("schema_version")
    if ver != CONTRACT_SCHEMA_VERSION:
        raise ValueError(f"Unsupported OpenAPIContract schema_version {ver!r}.")
    raw_ops = raw.get("operations", ())
    raw_schemas = raw.get("schemas", {})
    raw_issues = raw.get("issues", ())
    if not isinstance(raw_ops, (list, tuple)) or len(raw_ops) > active.max_operations:
        raise ValueError("operations invalid or exceeds max_operations.")
    if not isinstance(raw_schemas, Mapping) or len(raw_schemas) > active.max_schemas:
        raise ValueError("schemas invalid or exceeds max_schemas.")
    if not isinstance(raw_issues, (list, tuple)) or len(raw_issues) > active.max_issues:
        raise ValueError("issues invalid or exceeds max_issues.")

    contract = OpenAPIContract(
        schema_version=CONTRACT_SCHEMA_VERSION,
        contract_id=_req_str("contract_id", raw.get("contract_id")),
        openapi_version=_req_str("openapi_version", raw.get("openapi_version")),
        title=_req_str("title", raw.get("title")),
        version=_req_str("version", raw.get("version")),
        source_format=_req_str("source_format", raw.get("source_format")),
        operations=tuple(ContractOperation.from_dict(o) for o in raw_ops),
        schemas=tuple((str(k), NormalizedSchema.from_dict(v)) for k, v in sorted(raw_schemas.items())),
        security_schemes=tuple(
            ContractSecurityScheme.from_dict(s) for s in raw.get("security_schemes", ())
        ),
        issues=tuple(ContractIssue.from_dict(i) for i in raw_issues),
    )
    expected_sha = _req_sha256("content_sha256", raw.get("content_sha256"))
    if expected_sha != contract.content_sha256():
        raise ValueError("OpenAPIContract integrity mismatch: content_sha256.")
    return contract


def loads_contract_json(
    text: str,
    *,
    limits: ContractLimits | None = None,
) -> OpenAPIContract:
    active = limits or ContractLimits()
    if len(text.encode("utf-8")) > active.max_document_bytes:
        raise ValueError("OpenAPIContract JSON exceeds max_document_bytes.")
    try:
        raw = json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed OpenAPIContract JSON: {exc}") from exc
    return deserialize_contract(raw, limits=active)
