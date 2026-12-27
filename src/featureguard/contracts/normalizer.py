"""Deterministic OpenAPI 3.0.x / 3.1.x contract normalization engine (M20.5).

Transforms a M20.4 ``ParsedOpenAPIDocument`` into an immutable M20.3
``OpenAPIContract`` while preserving strict security and constraint invariants:
    - Zero external network or filesystem access (internal ``#/`` refs only).
    - Zero candidate-code execution or automatic mutation.
    - OpenAPI ``example`` / ``examples`` fields are NEVER copied into output
      to prevent secret-bearing examples from leaking into normalized artifacts.
    - Conflicting ``allOf`` constraints emit explicit ``ALLOF_CONFLICT`` errors
      instead of silently weakening or fabricating merged schemas.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import math
from typing import Any

from featureguard.contracts.config import ContractLimits
from featureguard.contracts.models import (
    CONTRACT_SCHEMA_VERSION,
    ContractIssue,
    ContractIssueSeverity,
    ContractOperation,
    ContractParameter,
    ContractResponse,
    ContractSecurityScheme,
    NormalizedSchema,
    OpenAPIContract,
    ParameterLocation,
    SecuritySchemeType,
    compute_operation_id,
)
from featureguard.contracts.parser import (
    OpenAPIParseError,
    ParsedOpenAPIDocument,
    resolve_internal_pointer,
)

_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_JSON_TYPES = frozenset({"string", "integer", "number", "boolean", "array", "object", "null"})


def _is_finite_num(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def _is_nonneg_int(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 0


def _tighten_lower_bound(
    inc: int | float | None,
    exc: int | float | None,
) -> tuple[int | float | None, int | float | None]:
    """Keep the tightest single lower bound (on tie, exclusive '>' wins over '>=')."""
    if inc is None or exc is None:
        return inc, exc
    if exc >= inc:
        return None, exc
    return inc, None


def _tighten_upper_bound(
    inc: int | float | None,
    exc: int | float | None,
) -> tuple[int | float | None, int | float | None]:
    """Keep the tightest single upper bound (on tie, exclusive '<' wins over '<=')."""
    if inc is None or exc is None:
        return inc, exc
    if exc <= inc:
        return None, exc
    return inc, None


def _merge_two_schemas(
    base: NormalizedSchema,
    other: NormalizedSchema,
    *,
    location: str,
    issues: list[ContractIssue],
) -> NormalizedSchema:
    """Deterministically merge two compatible NormalizedSchemas; flag conflicts."""
    # JSON types compatibility
    if base.json_types and other.json_types:
        common_types = tuple(sorted(set(base.json_types) & set(other.json_types)))
        if not common_types:
            issues.append(
                ContractIssue(
                    "ALLOF_CONFLICT",
                    ContractIssueSeverity.ERROR,
                    location,
                    f"Conflicting allOf JSON types: {list(base.json_types)} vs {list(other.json_types)}.",
                )
            )
            return base
        merged_types = common_types
    else:
        merged_types = base.json_types or other.json_types

    merged_nullable = base.nullable or other.nullable
    merged_required = tuple(sorted(set(base.required) | set(other.required)))

    # Tightening numeric bounds preserving inclusive vs exclusive semantics
    inc_min = (
        max(base.minimum, other.minimum)
        if base.minimum is not None and other.minimum is not None
        else (base.minimum if base.minimum is not None else other.minimum)
    )
    exc_min = (
        max(base.exclusive_minimum, other.exclusive_minimum)
        if base.exclusive_minimum is not None and other.exclusive_minimum is not None
        else (base.exclusive_minimum if base.exclusive_minimum is not None else other.exclusive_minimum)
    )
    merged_min, merged_exc_min = _tighten_lower_bound(inc_min, exc_min)

    inc_max = (
        min(base.maximum, other.maximum)
        if base.maximum is not None and other.maximum is not None
        else (base.maximum if base.maximum is not None else other.maximum)
    )
    exc_max = (
        min(base.exclusive_maximum, other.exclusive_maximum)
        if base.exclusive_maximum is not None and other.exclusive_maximum is not None
        else (base.exclusive_maximum if base.exclusive_maximum is not None else other.exclusive_maximum)
    )
    merged_max, merged_exc_max = _tighten_upper_bound(inc_max, exc_max)

    eff_lo = merged_exc_min if merged_exc_min is not None else merged_min
    lo_is_exc = merged_exc_min is not None
    eff_hi = merged_exc_max if merged_exc_max is not None else merged_max
    hi_is_exc = merged_exc_max is not None
    if eff_lo is not None and eff_hi is not None:
        if eff_lo > eff_hi or (eff_lo == eff_hi and (lo_is_exc or hi_is_exc)):
            issues.append(
                ContractIssue(
                    "ALLOF_CONFLICT",
                    ContractIssueSeverity.ERROR,
                    location,
                    f"Conflicting allOf numeric bounds: lower ({eff_lo}, exc={lo_is_exc}) vs upper ({eff_hi}, exc={hi_is_exc}).",
                )
            )

    # Tightening length / item bounds
    if base.min_length is not None and other.min_length is not None:
        merged_min_len: int | None = max(base.min_length, other.min_length)
    else:
        merged_min_len = base.min_length if base.min_length is not None else other.min_length
    if base.max_length is not None and other.max_length is not None:
        merged_max_len: int | None = min(base.max_length, other.max_length)
    else:
        merged_max_len = base.max_length if base.max_length is not None else other.max_length
    if merged_min_len is not None and merged_max_len is not None and merged_min_len > merged_max_len:
        issues.append(
            ContractIssue(
                "ALLOF_CONFLICT",
                ContractIssueSeverity.ERROR,
                location,
                f"Conflicting allOf string lengths: minLength ({merged_min_len}) > maxLength ({merged_max_len}).",
            )
        )

    if base.min_items is not None and other.min_items is not None:
        merged_min_items: int | None = max(base.min_items, other.min_items)
    else:
        merged_min_items = base.min_items if base.min_items is not None else other.min_items
    if base.max_items is not None and other.max_items is not None:
        merged_max_items: int | None = min(base.max_items, other.max_items)
    else:
        merged_max_items = base.max_items if base.max_items is not None else other.max_items
    if merged_min_items is not None and merged_max_items is not None and merged_min_items > merged_max_items:
        issues.append(
            ContractIssue(
                "ALLOF_CONFLICT",
                ContractIssueSeverity.ERROR,
                location,
                f"Conflicting allOf array sizes: minItems ({merged_min_items}) > maxItems ({merged_max_items}).",
            )
        )

    # Enum intersection
    if base.enum_values and other.enum_values:
        other_set = {repr(v): v for v in other.enum_values}
        merged_enum = tuple(v for v in base.enum_values if repr(v) in other_set)
        if not merged_enum:
            issues.append(
                ContractIssue(
                    "ALLOF_CONFLICT",
                    ContractIssueSeverity.ERROR,
                    location,
                    "Conflicting allOf enum constraints have empty intersection.",
                )
            )
    else:
        merged_enum = base.enum_values or other.enum_values

    # Properties merge
    props_map = dict(base.properties)
    for k, v in other.properties:
        if k in props_map:
            props_map[k] = _merge_two_schemas(
                props_map[k], v, location=f"{location}.properties.{k}", issues=issues
            )
        else:
            props_map[k] = v

    merged_items = base.items
    if base.items is not None and other.items is not None:
        merged_items = _merge_two_schemas(
            base.items, other.items, location=f"{location}.items", issues=issues
        )
    elif other.items is not None:
        merged_items = other.items

    return NormalizedSchema(
        json_types=merged_types,
        nullable=merged_nullable,
        required=merged_required,
        properties=tuple(sorted(props_map.items())),
        items=merged_items,
        enum_values=merged_enum,
        minimum=merged_min,
        maximum=merged_max,
        exclusive_minimum=merged_exc_min,
        exclusive_maximum=merged_exc_max,
        min_length=merged_min_len,
        max_length=merged_max_len,
        min_items=merged_min_items,
        max_items=merged_max_items,
        pattern=base.pattern or other.pattern,
        format=base.format or other.format,
        composition_kind="allOf",
        composition_refs=tuple(sorted(set(base.composition_refs) | set(other.composition_refs))),
        is_circular=base.is_circular or other.is_circular,
    )


def _normalize_schema(
    root: Mapping[str, Any],
    raw: Any,
    *,
    location: str,
    limits: ContractLimits,
    issues: list[ContractIssue],
    ref_stack: tuple[str, ...] = (),
    depth: int = 0,
) -> NormalizedSchema:
    if depth > limits.max_nesting_depth:
        issues.append(
            ContractIssue(
                "NESTING_LIMIT_EXCEEDED",
                ContractIssueSeverity.ERROR,
                location,
                f"Schema nesting depth exceeds max_nesting_depth ({limits.max_nesting_depth}).",
            )
        )
        return NormalizedSchema()
    if not isinstance(raw, Mapping):
        return NormalizedSchema()

    # Handle internal $ref with cycle & depth guards
    ref = raw.get("$ref")
    if isinstance(ref, str):
        if not ref.startswith("#"):
            issues.append(
                ContractIssue(
                    "EXTERNAL_REF_BLOCKED",
                    ContractIssueSeverity.ERROR,
                    location,
                    f"External $ref {ref!r} is forbidden during normalization.",
                )
            )
            return NormalizedSchema(ref_name=ref)
        if ref in ref_stack:
            return NormalizedSchema(ref_name=ref, is_circular=True)
        if len(ref_stack) >= limits.max_ref_depth:
            issues.append(
                ContractIssue(
                    "REF_DEPTH_EXCEEDED",
                    ContractIssueSeverity.ERROR,
                    location,
                    f"Schema $ref depth exceeds max_ref_depth ({limits.max_ref_depth}).",
                )
            )
            return NormalizedSchema(ref_name=ref)
        try:
            target = resolve_internal_pointer(root, ref)
        except OpenAPIParseError as exc:
            issues.append(
                ContractIssue("INVALID_REF", ContractIssueSeverity.ERROR, location, str(exc))
            )
            return NormalizedSchema(ref_name=ref)
        return _normalize_schema(
            root,
            target,
            location=ref,
            limits=limits,
            issues=issues,
            ref_stack=(*ref_stack, ref),
            depth=depth + 1,
        )

    # OpenAPI 3.0 nullable: true vs OpenAPI 3.1 type: ["string", "null"]
    raw_type = raw.get("type")
    nullable = bool(raw.get("nullable") is True)
    types_set: set[str] = set()
    if isinstance(raw_type, str) and raw_type in _JSON_TYPES:
        if raw_type == "null":
            nullable = True
        types_set.add(raw_type)
    elif isinstance(raw_type, list):
        for item in raw_type:
            if isinstance(item, str) and item in _JSON_TYPES:
                if item == "null":
                    nullable = True
                types_set.add(item)

    # Numeric bounds (preserve exact inclusive vs exclusive semantics across 3.0 & 3.1)
    minimum = raw.get("minimum") if _is_finite_num(raw.get("minimum")) else None
    maximum = raw.get("maximum") if _is_finite_num(raw.get("maximum")) else None
    exclusive_minimum: int | float | None = None
    exclusive_maximum: int | float | None = None
    exc_min = raw.get("exclusiveMinimum")
    exc_max = raw.get("exclusiveMaximum")
    if isinstance(exc_min, bool):
        if exc_min:
            if minimum is not None:
                exclusive_minimum = minimum
                minimum = None
            else:
                issues.append(
                    ContractIssue(
                        "ORPHAN_EXCLUSIVE_BOUND",
                        ContractIssueSeverity.WARNING,
                        location,
                        "OpenAPI 3.0 boolean exclusiveMinimum=true has no matching minimum.",
                    )
                )
    elif _is_finite_num(exc_min):
        minimum, exclusive_minimum = _tighten_lower_bound(minimum, exc_min)
    if isinstance(exc_max, bool):
        if exc_max:
            if maximum is not None:
                exclusive_maximum = maximum
                maximum = None
            else:
                issues.append(
                    ContractIssue(
                        "ORPHAN_EXCLUSIVE_BOUND",
                        ContractIssueSeverity.WARNING,
                        location,
                        "OpenAPI 3.0 boolean exclusiveMaximum=true has no matching maximum.",
                    )
                )
    elif _is_finite_num(exc_max):
        maximum, exclusive_maximum = _tighten_upper_bound(maximum, exc_max)

    min_length = raw.get("minLength") if _is_nonneg_int(raw.get("minLength")) else None
    max_length = raw.get("maxLength") if _is_nonneg_int(raw.get("maxLength")) else None
    min_items = raw.get("minItems") if _is_nonneg_int(raw.get("minItems")) else None
    max_items = raw.get("maxItems") if _is_nonneg_int(raw.get("maxItems")) else None
    pattern = raw.get("pattern") if isinstance(raw.get("pattern"), str) else None
    fmt = raw.get("format") if isinstance(raw.get("format"), str) else None

    raw_req = raw.get("required")
    required = (
        tuple(sorted({str(r) for r in raw_req if isinstance(r, str) and r.strip()}))
        if isinstance(raw_req, list)
        else ()
    )

    raw_enum = raw.get("enum")
    if isinstance(raw_enum, list):
        if len(raw_enum) > limits.max_enum_values:
            issues.append(
                ContractIssue(
                    "ENUM_TRUNCATED",
                    ContractIssueSeverity.WARNING,
                    location,
                    f"enum truncated to max_enum_values ({limits.max_enum_values}).",
                )
            )
            enum_values = tuple(raw_enum[: limits.max_enum_values])
        else:
            enum_values = tuple(raw_enum)
    else:
        enum_values = ()

    props_list: list[tuple[str, NormalizedSchema]] = []
    raw_props = raw.get("properties")
    if isinstance(raw_props, Mapping):
        keys = sorted(str(k) for k in raw_props.keys())
        if len(keys) > limits.max_properties_per_schema:
            issues.append(
                ContractIssue(
                    "PROPERTIES_TRUNCATED",
                    ContractIssueSeverity.WARNING,
                    location,
                    f"properties truncated to max_properties_per_schema ({limits.max_properties_per_schema}).",
                )
            )
            keys = keys[: limits.max_properties_per_schema]
        for k in keys:
            props_list.append(
                (
                    k,
                    _normalize_schema(
                        root,
                        raw_props[k],
                        location=f"{location}.properties.{k}",
                        limits=limits,
                        issues=issues,
                        ref_stack=ref_stack,
                        depth=depth + 1,
                    ),
                )
            )

    items_schema = (
        _normalize_schema(
            root,
            raw["items"],
            location=f"{location}.items",
            limits=limits,
            issues=issues,
            ref_stack=ref_stack,
            depth=depth + 1,
        )
        if "items" in raw and isinstance(raw["items"], Mapping)
        else None
    )

    base = NormalizedSchema(
        json_types=tuple(sorted(types_set)),
        nullable=nullable,
        required=required,
        properties=tuple(props_list),
        items=items_schema,
        enum_values=enum_values,
        minimum=minimum,
        maximum=maximum,
        exclusive_minimum=exclusive_minimum,
        exclusive_maximum=exclusive_maximum,
        min_length=min_length,
        max_length=max_length,
        min_items=min_items,
        max_items=max_items,
        pattern=pattern,
        format=fmt,
    )

    # Deterministic allOf merging (compatible constraints tighten; conflicts emit ERROR)
    raw_all_of = raw.get("allOf")
    if isinstance(raw_all_of, list) and raw_all_of:
        merged = base
        for idx, sub in enumerate(raw_all_of):
            sub_norm = _normalize_schema(
                root,
                sub,
                location=f"{location}.allOf[{idx}]",
                limits=limits,
                issues=issues,
                ref_stack=ref_stack,
                depth=depth + 1,
            )
            merged = _merge_two_schemas(merged, sub_norm, location=f"{location}.allOf[{idx}]", issues=issues)
        return merged

    # Preserve oneOf / anyOf structurally without speculative merging
    for comp_key in ("oneOf", "anyOf"):
        raw_comp = raw.get(comp_key)
        if isinstance(raw_comp, list) and raw_comp:
            comp_refs = tuple(
                sorted(
                    {
                        str(entry["$ref"])
                        for entry in raw_comp
                        if isinstance(entry, Mapping) and isinstance(entry.get("$ref"), str)
                    }
                )
            )
            return NormalizedSchema(
                json_types=base.json_types,
                nullable=base.nullable,
                required=base.required,
                properties=base.properties,
                items=base.items,
                enum_values=base.enum_values,
                minimum=base.minimum,
                maximum=base.maximum,
                exclusive_minimum=base.exclusive_minimum,
                exclusive_maximum=base.exclusive_maximum,
                min_length=base.min_length,
                max_length=base.max_length,
                min_items=base.min_items,
                max_items=base.max_items,
                pattern=base.pattern,
                format=base.format,
                composition_kind=comp_key,
                composition_refs=comp_refs,
            )

    return base


def _pick_json_media(content: Any) -> tuple[str | None, Any | None]:
    if not isinstance(content, Mapping):
        return None, None
    if "application/json" in content and isinstance(content["application/json"], Mapping):
        return "application/json", content["application/json"].get("schema")
    for ctype in sorted(str(k) for k in content.keys()):
        entry = content[ctype]
        if isinstance(entry, Mapping):
            return ctype, entry.get("schema")
    return None, None


def normalize_openapi_document(
    parsed: ParsedOpenAPIDocument,
    *,
    contract_id: str | None = None,
    limits: ContractLimits | None = None,
) -> OpenAPIContract:
    """Deterministically normalize a M20.4 ParsedOpenAPIDocument into OpenAPIContract."""
    active = limits or ContractLimits()
    doc = parsed.document
    issues: list[ContractIssue] = list(parsed.issues)

    info = doc.get("info", {})
    title = str(info.get("title", "Untitled API")).strip() or "Untitled API"
    version = str(info.get("version", "0.0.0")).strip() or "0.0.0"
    eff_id = contract_id or f"ctr-{hashlib.sha256(f'{title}|{version}|{parsed.openapi_version}'.encode('utf-8')).hexdigest()[:12]}"

    # Security schemes (metadata only — never examples or credentials)
    sec_schemes: list[ContractSecurityScheme] = []
    components = doc.get("components")
    if isinstance(components, Mapping):
        raw_sec = components.get("securitySchemes")
        if isinstance(raw_sec, Mapping):
            for name in sorted(str(k) for k in raw_sec.keys()):
                entry = raw_sec[name]
                if not isinstance(entry, Mapping):
                    continue
                try:
                    stype = SecuritySchemeType(str(entry.get("type", "")))
                except ValueError:
                    issues.append(
                        ContractIssue(
                            "UNSUPPORTED_SECURITY_SCHEME",
                            ContractIssueSeverity.UNSUPPORTED,
                            f"#/components/securitySchemes/{name}",
                            f"Unsupported security scheme type {entry.get('type')!r}.",
                        )
                    )
                    continue
                raw_in = entry.get("in") if stype is SecuritySchemeType.API_KEY else None
                sec_loc = (
                    raw_in
                    if isinstance(raw_in, str) and raw_in in {"header", "query", "cookie"}
                    else None
                )
                sec_schemes.append(
                    ContractSecurityScheme(
                        name=name,
                        scheme_type=stype,
                        http_scheme=entry.get("scheme") if isinstance(entry.get("scheme"), str) else None,
                        header_or_param_name=entry.get("name") if isinstance(entry.get("name"), str) else None,
                        location=sec_loc,
                    )
                )

    # Named component schemas
    norm_schemas: list[tuple[str, NormalizedSchema]] = []
    if isinstance(components, Mapping):
        raw_schemas = components.get("schemas")
        if isinstance(raw_schemas, Mapping):
            names = sorted(str(k) for k in raw_schemas.keys())[: active.max_schemas]
            for name in names:
                norm_schemas.append(
                    (
                        name,
                        _normalize_schema(
                            doc,
                            raw_schemas[name],
                            location=f"#/components/schemas/{name}",
                            limits=active,
                            issues=issues,
                            ref_stack=(f"#/components/schemas/{name}",),
                        ),
                    )
                )

    # Global security names
    global_sec: tuple[str, ...] = ()
    if isinstance(doc.get("security"), list):
        global_sec = tuple(
            sorted(
                {
                    str(k)
                    for req in doc["security"]
                    if isinstance(req, Mapping)
                    for k in req.keys()
                }
            )
        )

    # Operations
    operations: list[ContractOperation] = []
    paths = doc.get("paths")
    if isinstance(paths, Mapping):
        for path in sorted(str(p) for p in paths.keys()):
            path_item = paths[path]
            if not isinstance(path_item, Mapping):
                continue
            shared_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
            for method in _HTTP_METHODS:
                if method not in path_item or not isinstance(path_item[method], Mapping):
                    continue
                if len(operations) >= active.max_operations:
                    issues.append(
                        ContractIssue(
                            "OPERATIONS_TRUNCATED",
                            ContractIssueSeverity.WARNING,
                            "#/paths",
                            f"Operations truncated at max_operations ({active.max_operations}).",
                        )
                    )
                    break
                op_raw = path_item[method]
                op_id = compute_operation_id(method, path)
                raw_params = [*shared_params, *(op_raw.get("parameters") or [])]
                params: list[ContractParameter] = []
                for idx, p in enumerate(raw_params[: active.max_parameters_per_operation]):
                    if isinstance(p, Mapping) and isinstance(p.get("$ref"), str) and p["$ref"].startswith("#"):
                        try:
                            p = resolve_internal_pointer(doc, p["$ref"])
                        except OpenAPIParseError:
                            continue
                    if not isinstance(p, Mapping) or not isinstance(p.get("name"), str):
                        continue
                    try:
                        loc = ParameterLocation(str(p.get("in", "")))
                    except ValueError:
                        continue
                    p_schema = (
                        _normalize_schema(
                            doc,
                            p["schema"],
                            location=f"#/paths/{path}/{method}/parameters[{idx}]",
                            limits=active,
                            issues=issues,
                        )
                        if isinstance(p.get("schema"), Mapping)
                        else None
                    )
                    params.append(
                        ContractParameter(
                            name=p["name"],
                            location=loc,
                            required=bool(p.get("required") is True or loc is ParameterLocation.PATH),
                            schema=p_schema,
                        )
                    )

                req_ctype, req_sc_raw = _pick_json_media(
                    op_raw["requestBody"].get("content")
                    if isinstance(op_raw.get("requestBody"), Mapping)
                    else None
                )
                req_schema = (
                    _normalize_schema(
                        doc,
                        req_sc_raw,
                        location=f"#/paths/{path}/{method}/requestBody",
                        limits=active,
                        issues=issues,
                    )
                    if isinstance(req_sc_raw, Mapping)
                    else None
                )

                responses: list[ContractResponse] = []
                raw_resps = op_raw.get("responses")
                if isinstance(raw_resps, Mapping):
                    for code in sorted(str(c) for c in raw_resps.keys())[: active.max_responses_per_operation]:
                        r_obj = raw_resps[code]
                        if isinstance(r_obj, Mapping) and isinstance(r_obj.get("$ref"), str) and r_obj["$ref"].startswith("#"):
                            try:
                                r_obj = resolve_internal_pointer(doc, r_obj["$ref"])
                            except OpenAPIParseError:
                                continue
                        if not isinstance(r_obj, Mapping):
                            continue
                        r_ctype, r_sc_raw = _pick_json_media(r_obj.get("content"))
                        r_schema = (
                            _normalize_schema(
                                doc,
                                r_sc_raw,
                                location=f"#/paths/{path}/{method}/responses/{code}",
                                limits=active,
                                issues=issues,
                            )
                            if isinstance(r_sc_raw, Mapping)
                            else None
                        )
                        responses.append(ContractResponse(code, r_ctype, r_schema))

                op_sec = global_sec
                if isinstance(op_raw.get("security"), list):
                    op_sec = tuple(
                        sorted(
                            {
                                str(k)
                                for req in op_raw["security"]
                                if isinstance(req, Mapping)
                                for k in req.keys()
                            }
                        )
                    )

                tags = (
                    tuple(sorted({str(t) for t in op_raw.get("tags", ()) if isinstance(t, str) and t.strip()}))
                    if isinstance(op_raw.get("tags"), list)
                    else ()
                )
                summary = op_raw.get("summary") if isinstance(op_raw.get("summary"), str) else None
                operations.append(
                    ContractOperation(
                        operation_id=op_id,
                        method=method.upper(),
                        path=path,
                        summary=summary,
                        tags=tags,
                        parameters=tuple(params),
                        request_content_type=req_ctype,
                        request_schema=req_schema,
                        responses=tuple(responses),
                        security_schemes=op_sec,
                    )
                )

    return OpenAPIContract(
        schema_version=CONTRACT_SCHEMA_VERSION,
        contract_id=eff_id,
        openapi_version=parsed.openapi_version,
        title=title,
        version=version,
        source_format=parsed.source_format,
        operations=tuple(sorted(operations, key=lambda o: o.operation_id)),
        schemas=tuple(norm_schemas),
        security_schemes=tuple(sec_schemes),
        issues=tuple(issues[: active.max_issues]),
    )
