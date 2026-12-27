"""Deterministic schema-driven draft payload & assertion synthesizer (M20.6).

Generates reviewable, unapproved drafts from a normalized SpecTrace
``OpenAPIContract``. Zero randomness, zero HTTP execution, zero candidate-code
execution, zero external dependencies.

All generated artifacts carry ``approval_status = pending_approval`` and
``advisory_only = True``. M2 owns HTTP execution and M4 remains the sole
verification verdict authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import hashlib
import math
import re
from typing import Any

from featureguard.contracts.import_bundle import FORBIDDEN_SECRET_KEYS
from featureguard.contracts.models import (
    CONTRACT_SCHEMA_VERSION,
    ContractOperation,
    DraftProvenance,
    NormalizedSchema,
    OpenAPIContract,
)
from featureguard.oracle.models import AssertionKind


class DraftCategory(StrEnum):
    VALID = "valid"
    BOUNDARY = "boundary"
    NEGATIVE = "negative"


class DraftApprovalStatus(StrEnum):
    PENDING_APPROVAL = "pending_approval"


def _req_pos_int(name: str, value: object, *, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    if value > maximum:
        raise ValueError(f"{name} must not exceed {maximum}.")
    return value


@dataclass(frozen=True)
class DraftGenerationLimits:
    """Bounded limits preventing combinatorial explosion during draft synthesis."""

    max_drafts_per_operation: int = 50
    max_total_drafts: int = 500
    max_enum_variants: int = 10
    max_array_items: int = 10
    max_string_length: int = 256
    max_depth: int = 12

    def __post_init__(self) -> None:
        _req_pos_int("max_drafts_per_operation", self.max_drafts_per_operation, maximum=500)
        _req_pos_int("max_total_drafts", self.max_total_drafts, maximum=5_000)
        _req_pos_int("max_enum_variants", self.max_enum_variants, maximum=100)
        _req_pos_int("max_array_items", self.max_array_items, maximum=100)
        _req_pos_int("max_string_length", self.max_string_length, maximum=4_096)
        _req_pos_int("max_depth", self.max_depth, maximum=32)


@dataclass(frozen=True)
class DraftRequestPayload:
    """Reviewable, unapproved candidate request payload."""

    draft_id: str
    category: DraftCategory
    provenance: DraftProvenance
    constraint: str
    payload: Any
    description: str
    approval_status: DraftApprovalStatus = DraftApprovalStatus.PENDING_APPROVAL
    warnings: tuple[str, ...] = ()
    advisory_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "draft_id": self.draft_id,
            "category": self.category.value,
            "provenance": self.provenance.to_dict(),
            "constraint": self.constraint,
            "payload": self.payload,
            "description": self.description,
            "approval_status": self.approval_status.value,
            "warnings": list(self.warnings),
            "advisory_only": self.advisory_only,
        }


@dataclass(frozen=True)
class DraftAssertionCandidate:
    """Reviewable, unapproved draft M4 OracleAssertion candidate."""

    draft_id: str
    provenance: DraftProvenance
    assertion_kind: AssertionKind
    status_code: str
    expected: Any
    description: str
    json_path: str | None = None
    header_name: str | None = None
    approval_status: DraftApprovalStatus = DraftApprovalStatus.PENDING_APPROVAL
    advisory_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "draft_id": self.draft_id,
            "provenance": self.provenance.to_dict(),
            "assertion_kind": self.assertion_kind.value,
            "status_code": self.status_code,
            "json_path": self.json_path,
            "header_name": self.header_name,
            "expected": self.expected,
            "description": self.description,
            "approval_status": self.approval_status.value,
            "advisory_only": self.advisory_only,
        }


@dataclass(frozen=True)
class DraftSynthesisResult:
    """Deterministic output of contract-driven draft synthesis."""

    contract_id: str
    contract_sha256: str
    payload_drafts: tuple[DraftRequestPayload, ...]
    assertion_drafts: tuple[DraftAssertionCandidate, ...]
    binding_templates: tuple[dict[str, Any], ...]
    warnings: tuple[str, ...] = ()
    truncated: bool = False
    advisory_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CONTRACT_SCHEMA_VERSION,
            "contract_id": self.contract_id,
            "contract_sha256": self.contract_sha256,
            "payload_drafts": [d.to_dict() for d in self.payload_drafts],
            "assertion_drafts": [a.to_dict() for a in self.assertion_drafts],
            "binding_templates": list(self.binding_templates),
            "warnings": list(self.warnings),
            "truncated": self.truncated,
            "advisory_only": self.advisory_only,
        }


def _draft_id(prefix: str, *parts: str) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


def _primary_type(schema: NormalizedSchema) -> str | None:
    non_null = [t for t in schema.json_types if t != "null"]
    if non_null:
        return non_null[0]
    if schema.properties or schema.required:
        return "object"
    if schema.items is not None:
        return "array"
    if schema.nullable:
        return "null"
    return None


def _numeric_range_valid(schema: NormalizedSchema, is_int: bool) -> bool:
    lo = schema.exclusive_minimum if schema.exclusive_minimum is not None else schema.minimum
    lo_exc = schema.exclusive_minimum is not None
    hi = schema.exclusive_maximum if schema.exclusive_maximum is not None else schema.maximum
    hi_exc = schema.exclusive_maximum is not None
    if lo is None or hi is None:
        return True
    if lo > hi or (lo == hi and (lo_exc or hi_exc)):
        return False
    if is_int:
        eff_lo = math.floor(lo) + 1 if lo_exc else math.ceil(lo)
        eff_hi = math.ceil(hi) - 1 if hi_exc else math.floor(hi)
        return eff_lo <= eff_hi
    return True


def _sample_numeric(schema: NormalizedSchema, is_int: bool) -> tuple[int | float | None, str | None]:
    if not _numeric_range_valid(schema, is_int):
        return None, "Contradictory or empty numeric range; cannot synthesize valid value."
    lo = schema.exclusive_minimum if schema.exclusive_minimum is not None else schema.minimum
    lo_exc = schema.exclusive_minimum is not None
    hi = schema.exclusive_maximum if schema.exclusive_maximum is not None else schema.maximum
    hi_exc = schema.exclusive_maximum is not None

    if is_int:
        if lo is not None:
            return (math.floor(lo) + 1 if lo_exc else math.ceil(lo)), None
        if hi is not None:
            return (math.ceil(hi) - 1 if hi_exc else math.floor(hi)), None
        return 1, None

    if lo is not None and hi is not None:
        if lo_exc or hi_exc:
            val = (lo + hi) / 2.0
            if not math.isfinite(val) or (lo_exc and val <= lo) or (hi_exc and val >= hi):
                return None, "No safe finite float representable strictly between bounds."
            return val, None
        return float(lo), None
    if lo is not None:
        return (float(lo) + 1.0 if lo_exc else float(lo)), None
    if hi is not None:
        return (float(hi) - 1.0 if hi_exc else float(hi)), None
    return 1.0, None


def _sample_string(schema: NormalizedSchema, limits: DraftGenerationLimits, warnings: list[str]) -> str:
    fmt = (schema.format or "").strip().lower()
    if fmt == "email":
        base = "user@example.com"
    elif fmt == "uuid":
        base = "00000000-0000-0000-0000-000000000001"
    elif fmt == "date":
        base = "2026-01-01"
    elif fmt == "date-time":
        base = "2026-01-01T00:00:00Z"
    elif fmt == "uri":
        base = "https://example.com"
    else:
        if fmt:
            warnings.append(f"Unsupported string format {schema.format!r}; using generic representative text.")
        base = "sample"

    min_len = min(schema.min_length or 0, limits.max_string_length)
    max_len = min(schema.max_length, limits.max_string_length) if schema.max_length is not None else limits.max_string_length
    if len(base) < min_len:
        base = base + ("a" * (min_len - len(base)))
    if len(base) > max_len:
        base = base[:max_len]
    return base


def _secret_env_placeholder(key: str) -> str:
    norm = re.sub(r"[^A-Za-z0-9_]+", "_", key.strip()).strip("_").upper() or "SECRET"
    return f"${{{norm}}}"


def _build_valid_value(
    schema: NormalizedSchema,
    limits: DraftGenerationLimits,
    warnings: list[str],
    depth: int = 0,
) -> tuple[Any, bool]:
    """Return ``(representative_value, ok)`` deterministically."""
    if depth > limits.max_depth:
        warnings.append(f"Schema depth exceeded max_depth ({limits.max_depth}); truncated.")
        return None, False
    if schema.is_circular:
        warnings.append(f"Circular schema ref {schema.ref_name!r} terminated safely.")
        return (None if schema.nullable else {}), True
    if schema.enum_values:
        return schema.enum_values[0], True

    ptype = _primary_type(schema)
    if ptype == "null":
        return None, True
    if ptype == "boolean":
        return True, True
    if ptype == "integer":
        val, err = _sample_numeric(schema, is_int=True)
        if err:
            warnings.append(err)
            return None, False
        return val, True
    if ptype == "number":
        val, err = _sample_numeric(schema, is_int=False)
        if err:
            warnings.append(err)
            return None, False
        return val, True
    if ptype == "string":
        if schema.min_length is not None and schema.max_length is not None and schema.min_length > schema.max_length:
            warnings.append("Contradictory string length bounds (minLength > maxLength).")
            return None, False
        return _sample_string(schema, limits, warnings), True
    if ptype == "array":
        min_items = min(schema.min_items or 0, limits.max_array_items)
        if schema.min_items is not None and schema.max_items is not None and schema.min_items > schema.max_items:
            warnings.append("Contradictory array item bounds (minItems > maxItems).")
            return None, False
        if schema.items is None:
            return ["item"] * min_items, True
        item_val, ok = _build_valid_value(schema.items, limits, warnings, depth + 1)
        if not ok:
            return None, False
        count = max(1, min_items) if (schema.max_items is None or schema.max_items >= 1) else 0
        return [item_val] * min(count, limits.max_array_items), True
    if ptype == "object":
        props_map = dict(schema.properties)
        obj: dict[str, Any] = {}
        for key in sorted(props_map.keys()):
            if key in schema.required or len(obj) < len(schema.required) + 2:
                if key.strip().lower() in FORBIDDEN_SECRET_KEYS:
                    obj[key] = _secret_env_placeholder(key)
                    continue
                v, ok = _build_valid_value(props_map[key], limits, warnings, depth + 1)
                if not ok:
                    if key in schema.required:
                        return None, False
                    continue
                obj[key] = v
        return obj, True
    if schema.nullable:
        return None, True
    warnings.append("Schema lacks type/properties/enum; cannot synthesize reliable payload.")
    return None, False


def _wrong_type_value(ptype: str | None) -> Any:
    if ptype == "string":
        return 12345
    if ptype in {"integer", "number"}:
        return "not_a_number"
    if ptype == "boolean":
        return "not_a_boolean"
    if ptype == "array":
        return {"not": "an_array"}
    if ptype == "object":
        return "not_an_object"
    return None


def _synthesize_property_drafts(
    base_obj: dict[str, Any],
    prop_name: str,
    prop_schema: NormalizedSchema,
    *,
    op: ContractOperation,
    contract_id: str,
    contract_sha: str,
    limits: DraftGenerationLimits,
) -> list[DraftRequestPayload]:
    if prop_name.strip().lower() in FORBIDDEN_SECRET_KEYS:
        return []
    drafts: list[DraftRequestPayload] = []
    loc = f"#/paths/{op.path}/{op.method.lower()}/requestBody/properties/{prop_name}"
    prov = DraftProvenance(contract_id, contract_sha, op.operation_id, loc)
    ptype = _primary_type(prop_schema)

    def _add(cat: DraftCategory, constraint: str, val: Any, desc: str) -> None:
        cand = dict(base_obj)
        cand[prop_name] = val
        drafts.append(
            DraftRequestPayload(
                draft_id=_draft_id("drf", op.operation_id, cat.value, prop_name, constraint, repr(val)),
                category=cat,
                provenance=prov,
                constraint=constraint,
                payload=cand,
                description=desc,
            )
        )

    # Numeric boundaries (respecting inclusive vs exclusive strictly!)
    if ptype in {"integer", "number"} and _numeric_range_valid(prop_schema, ptype == "integer"):
        is_int = ptype == "integer"
        if prop_schema.minimum is not None:
            _add(DraftCategory.BOUNDARY, f"minimum:{prop_name}", prop_schema.minimum, f"At inclusive minimum {prop_schema.minimum}.")
            _add(DraftCategory.NEGATIVE, f"below_minimum:{prop_name}", prop_schema.minimum - 1, f"Below inclusive minimum {prop_schema.minimum}.")
        if prop_schema.exclusive_minimum is not None:
            em = prop_schema.exclusive_minimum
            valid_above = math.floor(em) + 1 if is_int else float(em) + 1.0
            if math.isfinite(valid_above):
                _add(DraftCategory.BOUNDARY, f"exclusive_minimum_valid:{prop_name}", valid_above, f"Strictly above exclusiveMinimum {em}.")
            _add(DraftCategory.NEGATIVE, f"at_exclusive_minimum:{prop_name}", em, f"Equal to exclusiveMinimum {em} (must be rejected).")
        if prop_schema.maximum is not None:
            _add(DraftCategory.BOUNDARY, f"maximum:{prop_name}", prop_schema.maximum, f"At inclusive maximum {prop_schema.maximum}.")
            _add(DraftCategory.NEGATIVE, f"above_maximum:{prop_name}", prop_schema.maximum + 1, f"Above inclusive maximum {prop_schema.maximum}.")
        if prop_schema.exclusive_maximum is not None:
            ex = prop_schema.exclusive_maximum
            valid_below = math.ceil(ex) - 1 if is_int else float(ex) - 1.0
            if math.isfinite(valid_below):
                _add(DraftCategory.BOUNDARY, f"exclusive_maximum_valid:{prop_name}", valid_below, f"Strictly below exclusiveMaximum {ex}.")
            _add(DraftCategory.NEGATIVE, f"at_exclusive_maximum:{prop_name}", ex, f"Equal to exclusiveMaximum {ex} (must be rejected).")

    # String length boundaries
    if ptype == "string":
        if prop_schema.min_length is not None and prop_schema.min_length > 0:
            ml = min(prop_schema.min_length, limits.max_string_length)
            _add(DraftCategory.BOUNDARY, f"min_length:{prop_name}", "a" * ml, f"Exact minLength {prop_schema.min_length}.")
            _add(DraftCategory.NEGATIVE, f"below_min_length:{prop_name}", "a" * (ml - 1), f"Shorter than minLength {prop_schema.min_length}.")
        if prop_schema.max_length is not None and prop_schema.max_length < limits.max_string_length:
            _add(DraftCategory.BOUNDARY, f"max_length:{prop_name}", "a" * prop_schema.max_length, f"Exact maxLength {prop_schema.max_length}.")
            _add(DraftCategory.NEGATIVE, f"above_max_length:{prop_name}", "a" * (prop_schema.max_length + 1), f"Longer than maxLength {prop_schema.max_length}.")

    # Array length boundaries
    if ptype == "array":
        if prop_schema.min_items is not None and prop_schema.min_items > 0:
            mi = min(prop_schema.min_items, limits.max_array_items)
            _add(DraftCategory.NEGATIVE, f"below_min_items:{prop_name}", ["x"] * (mi - 1), f"Fewer than minItems {prop_schema.min_items}.")
        if prop_schema.max_items is not None and prop_schema.max_items < limits.max_array_items:
            _add(DraftCategory.NEGATIVE, f"above_max_items:{prop_name}", ["x"] * (prop_schema.max_items + 1), f"More than maxItems {prop_schema.max_items}.")

    # Enum boundaries & invalid enum value
    if prop_schema.enum_values:
        for val in prop_schema.enum_values[: limits.max_enum_variants]:
            _add(DraftCategory.BOUNDARY, f"enum:{prop_name}", val, f"Declared enum value for '{prop_name}'.")
        _add(DraftCategory.NEGATIVE, f"invalid_enum:{prop_name}", "__spectrace_invalid_enum__", f"Value outside enum for '{prop_name}'.")

    # Nullable valid vs invalid
    if prop_schema.nullable:
        _add(DraftCategory.BOUNDARY, f"nullable:{prop_name}", None, f"Null permitted for nullable '{prop_name}'.")
    elif ptype is not None and ptype != "null":
        _add(DraftCategory.NEGATIVE, f"invalid_null:{prop_name}", None, f"Null rejected for non-nullable '{prop_name}'.")

    # Wrong primitive type
    if ptype is not None and ptype != "null" and not prop_schema.enum_values:
        _add(DraftCategory.NEGATIVE, f"wrong_type:{prop_name}", _wrong_type_value(ptype), f"Wrong type for '{prop_name}' (expected {ptype}).")

    return drafts


def _synthesize_assertions(
    op: ContractOperation,
    contract_id: str,
    contract_sha: str,
) -> list[DraftAssertionCandidate]:
    out: list[DraftAssertionCandidate] = []
    for resp in sorted(op.responses, key=lambda r: r.status_code):
        if not resp.status_code.isdigit():
            continue
        code_int = int(resp.status_code)
        loc = f"#/paths/{op.path}/{op.method.lower()}/responses/{resp.status_code}"
        prov = DraftProvenance(contract_id, contract_sha, op.operation_id, loc)
        out.append(
            DraftAssertionCandidate(
                draft_id=_draft_id("dat", op.operation_id, resp.status_code, "status"),
                provenance=prov,
                assertion_kind=AssertionKind.HTTP_STATUS,
                status_code=resp.status_code,
                expected=code_int,
                description=f"Expect HTTP {code_int} for {op.method} {op.path}.",
            )
        )
        if resp.content_type:
            out.append(
                DraftAssertionCandidate(
                    draft_id=_draft_id("dat", op.operation_id, resp.status_code, "ctype"),
                    provenance=prov,
                    assertion_kind=AssertionKind.RESPONSE_HEADER_EQUALS,
                    status_code=resp.status_code,
                    header_name="content-type",
                    expected=resp.content_type,
                    description=f"Expect Content-Type '{resp.content_type}'.",
                )
            )
        if resp.schema is not None and resp.schema.properties:
            for pname, psc in sorted(resp.schema.properties):
                pt = _primary_type(psc)
                if pt in {"string", "integer", "number", "boolean", "array", "object"}:
                    out.append(
                        DraftAssertionCandidate(
                            draft_id=_draft_id("dat", op.operation_id, resp.status_code, "type", pname),
                            provenance=DraftProvenance(contract_id, contract_sha, op.operation_id, f"{loc}/properties/{pname}"),
                            assertion_kind=AssertionKind.JSON_FIELD_TYPE,
                            status_code=resp.status_code,
                            json_path=f"$.{pname}",
                            expected=pt,
                            description=f"Expect '$.{pname}' to have JSON type '{pt}'.",
                        )
                    )
                if pt in {"integer", "number"} and psc.exclusive_minimum is not None:
                    out.append(
                        DraftAssertionCandidate(
                            draft_id=_draft_id("dat", op.operation_id, resp.status_code, "gt", pname),
                            provenance=DraftProvenance(contract_id, contract_sha, op.operation_id, f"{loc}/properties/{pname}"),
                            assertion_kind=AssertionKind.NUMERIC_COMPARE,
                            status_code=resp.status_code,
                            json_path=f"$.{pname}",
                            expected={"op": "gt", "value": psc.exclusive_minimum},
                            description=f"Expect '$.{pname}' > {psc.exclusive_minimum}.",
                        )
                    )
                elif pt in {"integer", "number"} and psc.minimum is not None:
                    out.append(
                        DraftAssertionCandidate(
                            draft_id=_draft_id("dat", op.operation_id, resp.status_code, "gte", pname),
                            provenance=DraftProvenance(contract_id, contract_sha, op.operation_id, f"{loc}/properties/{pname}"),
                            assertion_kind=AssertionKind.NUMERIC_COMPARE,
                            status_code=resp.status_code,
                            json_path=f"$.{pname}",
                            expected={"op": "gte", "value": psc.minimum},
                            description=f"Expect '$.{pname}' >= {psc.minimum}.",
                        )
                    )
    return out


def synthesize_contract_drafts(
    contract: OpenAPIContract,
    *,
    limits: DraftGenerationLimits | None = None,
) -> DraftSynthesisResult:
    """Deterministically generate bounded, unapproved draft payloads, assertions & bindings."""
    active = limits or DraftGenerationLimits()
    contract_sha = contract.content_sha256()
    payload_drafts: list[DraftRequestPayload] = []
    assertion_drafts: list[DraftAssertionCandidate] = []
    binding_templates: list[dict[str, Any]] = []
    warnings: list[str] = []
    truncated = False

    for op in sorted(contract.operations, key=lambda o: o.operation_id):
        binding_templates.append(
            {
                "operation_id": op.operation_id,
                "method": op.method,
                "path": op.path,
                "status": DraftApprovalStatus.PENDING_APPROVAL.value,
                "security_schemes": list(op.security_schemes),
                "contract_id": contract.contract_id,
                "contract_sha256": contract_sha,
            }
        )
        assertion_drafts.extend(_synthesize_assertions(op, contract.contract_id, contract_sha))

        if op.request_schema is None:
            continue
        if len(payload_drafts) >= active.max_total_drafts:
            truncated = True
            break

        op_warns: list[str] = []
        base_val, ok = _build_valid_value(op.request_schema, active, op_warns)
        warnings.extend(op_warns)
        if not ok:
            continue

        op_drafts: list[DraftRequestPayload] = [
            DraftRequestPayload(
                draft_id=_draft_id("drf", op.operation_id, "valid", "base"),
                category=DraftCategory.VALID,
                provenance=DraftProvenance(
                    contract.contract_id,
                    contract_sha,
                    op.operation_id,
                    f"#/paths/{op.path}/{op.method.lower()}/requestBody",
                ),
                constraint="valid_representative",
                payload=base_val,
                description=f"Representative valid payload for {op.method} {op.path}.",
                warnings=tuple(op_warns),
            )
        ]

        if isinstance(base_val, dict):
            props_map = dict(op.request_schema.properties)
            # Missing required property negative drafts
            for req_key in sorted(op.request_schema.required):
                if req_key in base_val:
                    missing_obj = {k: v for k, v in base_val.items() if k != req_key}
                    op_drafts.append(
                        DraftRequestPayload(
                            draft_id=_draft_id("drf", op.operation_id, "negative", "missing", req_key),
                            category=DraftCategory.NEGATIVE,
                            provenance=DraftProvenance(
                                contract.contract_id,
                                contract_sha,
                                op.operation_id,
                                f"#/paths/{op.path}/{op.method.lower()}/requestBody/required/{req_key}",
                            ),
                            constraint=f"missing_required:{req_key}",
                            payload=missing_obj,
                            description=f"Omit required property '{req_key}'.",
                        )
                    )
            for prop_name in sorted(props_map.keys()):
                op_drafts.extend(
                    _synthesize_property_drafts(
                        base_val,
                        prop_name,
                        props_map[prop_name],
                        op=op,
                        contract_id=contract.contract_id,
                        contract_sha=contract_sha,
                        limits=active,
                    )
                )

        if len(op_drafts) > active.max_drafts_per_operation:
            op_drafts = op_drafts[: active.max_drafts_per_operation]
            truncated = True
        room = active.max_total_drafts - len(payload_drafts)
        if len(op_drafts) > room:
            op_drafts = op_drafts[:room]
            truncated = True
        payload_drafts.extend(op_drafts)

    return DraftSynthesisResult(
        contract_id=contract.contract_id,
        contract_sha256=contract_sha,
        payload_drafts=tuple(payload_drafts),
        assertion_drafts=tuple(assertion_drafts),
        binding_templates=tuple(binding_templates),
        warnings=tuple(warnings),
        truncated=truncated,
        advisory_only=True,
    )
