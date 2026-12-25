"""Bounded, safe OpenAPI 3.0.x / 3.1.x parser & internal $ref resolver (M20.4).

Security guarantees:
    - Zero external network requests and zero filesystem access through ``$ref``.
    - Strict UTF-8, byte limit, duplicate-key rejection, NaN/Infinity rejection,
      and nesting-depth enforcement before returning parsed structures.
    - YAML is supported only if ``PyYAML`` is already installed, using a hardened
      SafeLoader subclass rejecting duplicate keys, excessive aliases, and
      arbitrary object tags. Never calls ``yaml.load``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
import re
from typing import Any

from featureguard.contracts.config import ContractLimits
from featureguard.contracts.models import ContractIssue, ContractIssueSeverity

_OPENAPI_VERSION_RE = re.compile(r"^3\.(0|1)\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$")
_INVALID_ESCAPE_RE = re.compile(r"~(?![01])")
_ARRAY_INDEX_RE = re.compile(r"0|[1-9][0-9]*")


class OpenAPIParseError(ValueError):
    """Raised on fatal OpenAPI parsing or structural validation errors."""


@dataclass(frozen=True)
class ParsedOpenAPIDocument:
    """Validated intermediate OpenAPI document ready for M20.5 normalization."""

    openapi_version: str
    source_format: str
    document: Mapping[str, Any]
    resolved_refs: tuple[str, ...]
    circular_refs: tuple[str, ...]
    issues: tuple[ContractIssue, ...]
    is_valid: bool


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise OpenAPIParseError(f"Duplicate JSON mapping key {k!r} is not allowed.")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise OpenAPIParseError(f"Non-standard JSON constant {token!r} is not allowed.")


def _check_depth(obj: Any, *, max_depth: int, depth: int = 0) -> None:
    if depth > max_depth:
        raise OpenAPIParseError(f"Document nesting depth exceeds max_nesting_depth ({max_depth}).")
    if isinstance(obj, Mapping):
        for v in obj.values():
            _check_depth(v, max_depth=max_depth, depth=depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _check_depth(item, max_depth=max_depth, depth=depth + 1)


def _prescan_json_depth(text: str, *, max_depth: int) -> None:
    """Pre-scan JSON bracket/brace depth while respecting quoted strings & escapes."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise OpenAPIParseError(
                    f"Document nesting depth exceeds max_nesting_depth ({max_depth})."
                )
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _decode_bytes(raw: bytes | str, limits: ContractLimits) -> str:
    if isinstance(raw, bytes):
        if len(raw) > limits.max_document_bytes:
            raise OpenAPIParseError(
                f"OpenAPI document exceeds max_document_bytes ({len(raw)} > {limits.max_document_bytes})."
            )
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise OpenAPIParseError(f"Invalid UTF-8 encoding in OpenAPI document: {exc}") from exc
    if not isinstance(raw, str):
        raise OpenAPIParseError("OpenAPI document input must be bytes or str.")
    if len(raw.encode("utf-8")) > limits.max_document_bytes:
        raise OpenAPIParseError("OpenAPI document exceeds max_document_bytes.")
    return raw


def _parse_yaml_safe(text: str, limits: ContractLimits) -> Any:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise OpenAPIParseError(
            "YAML OpenAPI input is unsupported because PyYAML is not installed. "
            "Export the contract as JSON (no extra dependencies required)."
        ) from exc

    alias_count = 0
    composed_nodes = 0
    constructed_nodes = 0
    active_nodes: set[int] = set()

    class _BoundedSafeLoader(yaml.SafeLoader):
        def compose_node(self, parent: Any, index: Any) -> Any:
            nonlocal alias_count, composed_nodes
            composed_nodes += 1
            if composed_nodes > limits.max_yaml_nodes:
                raise OpenAPIParseError(
                    f"YAML node count exceeds max_yaml_nodes ({limits.max_yaml_nodes})."
                )
            if self.check_event(yaml.AliasEvent):
                alias_count += 1
                if alias_count > limits.max_yaml_aliases:
                    raise OpenAPIParseError(
                        f"YAML alias count exceeds max_yaml_aliases ({limits.max_yaml_aliases})."
                    )
            return super().compose_node(parent, index)

        def construct_object(self, node: Any, deep: bool = False) -> Any:
            nonlocal constructed_nodes
            nid = id(node)
            if nid in active_nodes:
                raise OpenAPIParseError("Recursive YAML alias detected and rejected.")
            constructed_nodes += 1
            if constructed_nodes > limits.max_yaml_nodes:
                raise OpenAPIParseError(
                    f"YAML expanded node count exceeds max_yaml_nodes ({limits.max_yaml_nodes})."
                )
            # Track active construction stack & disable shared-object memo reuse so alias expansion is counted
            active_nodes.add(nid)
            try:
                if deep or node.id == "mapping" or node.id == "sequence":
                    self.constructed_objects.pop(node, None)
                return super().construct_object(node, deep=True)
            finally:
                active_nodes.discard(nid)

    def _construct_mapping_no_dup(loader: Any, node: Any, deep: bool = False) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=True)
            if not isinstance(key, str):
                raise OpenAPIParseError("YAML mapping keys must be strings.")
            if key in mapping:
                raise OpenAPIParseError(f"Duplicate YAML mapping key {key!r} is not allowed.")
            mapping[key] = loader.construct_object(value_node, deep=True)
        return mapping

    _BoundedSafeLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        _construct_mapping_no_dup,
    )
    try:
        return yaml.load(text, Loader=_BoundedSafeLoader)  # noqa: S506 (hardened SafeLoader subclass)
    except OpenAPIParseError:
        raise
    except RecursionError as exc:
        raise OpenAPIParseError(
            f"YAML nesting depth exceeded parser recursion limit (max_nesting_depth={limits.max_nesting_depth})."
        ) from exc
    except yaml.YAMLError as exc:
        raise OpenAPIParseError(f"Malformed or unsafe YAML OpenAPI document: {exc}") from exc


def resolve_internal_pointer(root: Mapping[str, Any], pointer: str) -> Any:
    """Resolve an internal RFC 6901 JSON Pointer (``#/...``) inside ``root``."""
    if not isinstance(pointer, str) or not pointer:
        raise OpenAPIParseError("Empty $ref pointer.")
    if not pointer.startswith("#"):
        raise OpenAPIParseError(
            f"External or remote $ref {pointer!r} is forbidden (internal '#/' references only)."
        )
    if pointer == "#":
        return root
    if not pointer.startswith("#/"):
        raise OpenAPIParseError(f"Invalid JSON Pointer {pointer!r}: expected '#/...' format.")

    current: Any = root
    for raw_token in pointer[2:].split("/"):
        if _INVALID_ESCAPE_RE.search(raw_token):
            raise OpenAPIParseError(f"Invalid JSON Pointer escape in {pointer!r}.")
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, Mapping):
            if token not in current:
                raise OpenAPIParseError(f"Missing internal $ref target: {pointer!r}.")
            current = current[token]
        elif isinstance(current, list):
            if not _ARRAY_INDEX_RE.fullmatch(token):
                raise OpenAPIParseError(f"Invalid array index {token!r} in $ref {pointer!r}.")
            idx = int(token)
            if idx >= len(current):
                raise OpenAPIParseError(f"Array index out of bounds in $ref {pointer!r}.")
            current = current[idx]
        else:
            raise OpenAPIParseError(f"Cannot traverse non-container at {pointer!r}.")
    return current


def _collect_and_check_refs(
    root: Mapping[str, Any],
    node: Any,
    *,
    limits: ContractLimits,
    stack: tuple[str, ...],
    resolved: set[str],
    circular: set[str],
    issues: list[ContractIssue],
    completed_depth: dict[str, int] | None = None,
) -> int:
    """Recursively validate internal $refs with cycle guard and diamond memoization.

    Returns the maximum additional $ref chain depth reachable from ``node``.
    """
    memo = completed_depth if completed_depth is not None else {}
    max_sub_depth = 0
    if isinstance(node, Mapping):
        ref = node.get("$ref")
        if isinstance(ref, str):
            if not ref.startswith("#"):
                issues.append(
                    ContractIssue(
                        "EXTERNAL_REF_BLOCKED",
                        ContractIssueSeverity.ERROR,
                        ref,
                        f"External/remote $ref {ref!r} is blocked.",
                    )
                )
                return 0
            if ref in stack:
                circular.add(ref)
                issues.append(
                    ContractIssue(
                        "CIRCULAR_REF",
                        ContractIssueSeverity.WARNING,
                        ref,
                        f"Circular internal reference detected: {ref}.",
                    )
                )
                return 0
            if len(stack) >= limits.max_ref_depth:
                issues.append(
                    ContractIssue(
                        "REF_DEPTH_EXCEEDED",
                        ContractIssueSeverity.ERROR,
                        ref,
                        f"Internal $ref depth exceeds max_ref_depth ({limits.max_ref_depth}).",
                    )
                )
                return 0
            if ref in memo:
                if len(stack) + 1 + memo[ref] > limits.max_ref_depth:
                    issues.append(
                        ContractIssue(
                            "REF_DEPTH_EXCEEDED",
                            ContractIssueSeverity.ERROR,
                            ref,
                            f"Internal $ref depth exceeds max_ref_depth ({limits.max_ref_depth}).",
                        )
                    )
                return 1 + memo[ref]
            try:
                target = resolve_internal_pointer(root, ref)
            except OpenAPIParseError as exc:
                issues.append(
                    ContractIssue(
                        "INVALID_REF",
                        ContractIssueSeverity.ERROR,
                        ref,
                        str(exc),
                    )
                )
                return 0
            resolved.add(ref)
            before_circular = len(circular)
            sub_depth = _collect_and_check_refs(
                root,
                target,
                limits=limits,
                stack=(*stack, ref),
                resolved=resolved,
                circular=circular,
                issues=issues,
                completed_depth=memo,
            )
            # Only memoize subtrees confirmed non-circular from this traversal
            if len(circular) == before_circular:
                memo[ref] = sub_depth
            return 1 + sub_depth
        for v in node.values():
            d = _collect_and_check_refs(
                root,
                v,
                limits=limits,
                stack=stack,
                resolved=resolved,
                circular=circular,
                issues=issues,
                completed_depth=memo,
            )
            if d > max_sub_depth:
                max_sub_depth = d
    elif isinstance(node, list):
        for item in node:
            d = _collect_and_check_refs(
                root,
                item,
                limits=limits,
                stack=stack,
                resolved=resolved,
                circular=circular,
                issues=issues,
                completed_depth=memo,
            )
            if d > max_sub_depth:
                max_sub_depth = d
    return max_sub_depth


def _detect_format(text: str, fmt_hint: str | None) -> str:
    if fmt_hint is not None:
        norm = fmt_hint.strip().lower()
        if norm in {"json", "yaml", "yml"}:
            return "yaml" if norm == "yml" else norm
        raise OpenAPIParseError(f"Unsupported OpenAPI format {fmt_hint!r}; expected 'json' or 'yaml'.")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "json"
    return "yaml"


def parse_openapi_document(
    raw: bytes | str,
    *,
    source_format: str | None = None,
    limits: ContractLimits | None = None,
) -> ParsedOpenAPIDocument:
    """Safely parse and structurally validate an OpenAPI 3.0.x / 3.1.x document."""
    active = limits or ContractLimits()
    text = _decode_bytes(raw, active)
    if not text.strip():
        raise OpenAPIParseError("OpenAPI document is empty.")
    fmt = _detect_format(text, source_format)

    if fmt == "json":
        _prescan_json_depth(text, max_depth=active.max_nesting_depth)
        try:
            doc = json.loads(
                text,
                object_pairs_hook=_no_duplicate_keys_hook,
                parse_constant=_reject_json_constant,
            )
        except OpenAPIParseError:
            raise
        except RecursionError as exc:
            raise OpenAPIParseError(
                f"JSON nesting depth exceeded parser recursion limit (max_nesting_depth={active.max_nesting_depth})."
            ) from exc
        except json.JSONDecodeError as exc:
            raise OpenAPIParseError(f"Malformed OpenAPI JSON: {exc}") from exc
    else:
        doc = _parse_yaml_safe(text, active)

    if not isinstance(doc, Mapping):
        raise OpenAPIParseError("OpenAPI root document must be a JSON/YAML object.")
    _check_depth(doc, max_depth=active.max_nesting_depth)

    issues: list[ContractIssue] = []
    version = doc.get("openapi")
    if not isinstance(version, str) or not _OPENAPI_VERSION_RE.match(version):
        raise OpenAPIParseError(
            f"Unsupported or missing 'openapi' version {version!r}; expected 3.0.x or 3.1.x."
        )

    info = doc.get("info")
    if not isinstance(info, Mapping) or not isinstance(info.get("title"), str) or not isinstance(info.get("version"), str):
        raise OpenAPIParseError("OpenAPI document requires 'info' object with string 'title' and 'version'.")

    paths = doc.get("paths")
    if paths is None:
        if version.startswith("3.1.") and isinstance(doc.get("webhooks"), Mapping):
            issues.append(
                ContractIssue(
                    "WEBHOOKS_UNSUPPORTED",
                    ContractIssueSeverity.UNSUPPORTED,
                    "#/webhooks",
                    "OpenAPI 3.1 webhooks are recognized but not synthesized into HTTP tests.",
                )
            )
            paths = {}
        else:
            raise OpenAPIParseError("OpenAPI document requires a 'paths' object.")
    if not isinstance(paths, Mapping):
        raise OpenAPIParseError("OpenAPI 'paths' must be a mapping.")

    if len(paths) > active.max_operations:
        issues.append(
            ContractIssue(
                "PATH_LIMIT_WARNING",
                ContractIssueSeverity.WARNING,
                "#/paths",
                f"Document has {len(paths)} path entries (above max_operations={active.max_operations}).",
            )
        )

    resolved_refs: set[str] = set()
    circular_refs: set[str] = set()
    _collect_and_check_refs(
        doc,
        doc,
        limits=active,
        stack=(),
        resolved=resolved_refs,
        circular=circular_refs,
        issues=issues,
    )
    has_errors = any(i.severity is ContractIssueSeverity.ERROR for i in issues)
    return ParsedOpenAPIDocument(
        openapi_version=version,
        source_format=fmt,
        document=doc,
        resolved_refs=tuple(sorted(resolved_refs)),
        circular_refs=tuple(sorted(circular_refs)),
        issues=tuple(issues[: active.max_issues]),
        is_valid=not has_errors,
    )
