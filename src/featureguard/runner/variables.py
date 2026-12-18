"""Pure-Python variable substitution and extraction engine for the HTTP runner.

Mapping convention for ``TestStep.extract_vars``:
    ``{"<var_name>": "<expression>"}``
where ``<expression>`` is either:
- A JSON dot/index path (with optional ``$.`` prefix), e.g. ``"data.id"``,
  ``"items.0.id"``, or ``"$.data.id"``.
- A case-insensitive response header lookup, e.g. ``"header:Location"``.

Substitution syntax:
    ``{{var_name}}`` inside request paths, header values, and string values
    within request bodies (including nested dicts and lists).
"""

from collections.abc import Mapping
import re
from typing import Any


_PLACEHOLDER_RE = re.compile(r"\{\{\s*((?:env:)?[A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_HEADER_PREFIX = "header:"


class VariableError(ValueError):
    """Base error for variable substitution and extraction failures."""


class MissingVariableError(VariableError):
    """Raised when a placeholder references an undefined variable."""


class UnsupportedVariableValueError(VariableError):
    """Raised when a placeholder resolves to a non-scalar or null value."""


class VariableExtractionError(VariableError):
    """Raised when extracting a variable from response data or headers fails."""


def _format_scalar(var_name: str, value: Any) -> str:
    """Convert a scalar variable value to string, rejecting null and containers."""
    if value is None or isinstance(value, (dict, list, tuple, set)):
        raise UnsupportedVariableValueError(
            f"Variable {var_name!r} has unsupported type {type(value).__name__}; "
            "only scalar values (str, int, float, bool) can be substituted."
        )
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    raise UnsupportedVariableValueError(
        f"Variable {var_name!r} has unsupported type {type(value).__name__}; "
        "only scalar values (str, int, float, bool) can be substituted."
    )


def substitute_string(text: str, variables: Mapping[str, Any]) -> str:
    """Substitute all ``{{var_name}}`` placeholders in a string."""
    if "{{" not in text:
        return text

    def _replace(match: re.Match[str]) -> str:
        var_name = match.group(1)
        if var_name not in variables:
            raise MissingVariableError(
                f"Missing variable {var_name!r} required for placeholder substitution."
            )
        return _format_scalar(var_name, variables[var_name])

    return _PLACEHOLDER_RE.sub(_replace, text)


def substitute_path(path: str, variables: Mapping[str, Any]) -> str:
    """Substitute placeholders in a request path without mutating the input."""
    return substitute_string(path, variables)


def substitute_headers(
    headers: Mapping[str, str],
    variables: Mapping[str, Any],
) -> dict[str, str]:
    """Return a new headers dict with placeholders substituted in values."""
    return {
        key: substitute_string(value, variables)
        for key, value in headers.items()
    }


def substitute_body(body: Any, variables: Mapping[str, Any]) -> Any:
    """Recursively substitute placeholders in string values of a request body.

    Non-string JSON values (numbers, booleans, None) are preserved as-is.
    Original dictionaries and lists are never mutated.
    """
    if isinstance(body, str):
        return substitute_string(body, variables)
    if isinstance(body, dict):
        return {
            key: substitute_body(value, variables)
            for key, value in body.items()
        }
    if isinstance(body, list):
        return [substitute_body(item, variables) for item in body]
    return body


def _extract_header(header_name: str, response_headers: Mapping[str, str] | None) -> str:
    """Extract a header value using case-insensitive header name lookup."""
    if not header_name:
        raise VariableExtractionError("Header extraction expression must specify a header name.")
    if response_headers is None:
        raise VariableExtractionError(
            f"Cannot extract header {header_name!r}: no response headers provided."
        )
    target = header_name.lower()
    for key, value in response_headers.items():
        if key.lower() == target:
            return value
    raise VariableExtractionError(
        f"Response header {header_name!r} was not found."
    )


def _extract_json_path(expression: str, response_body: Any) -> Any:
    """Extract a value from parsed JSON response data using dot/index notation."""
    normalized = expression[2:] if expression.startswith("$.") else expression
    if not normalized or normalized.startswith(".") or normalized.endswith(".") or ".." in normalized:
        raise VariableExtractionError(
            f"Invalid JSON extraction path {expression!r}."
        )

    if not isinstance(response_body, (dict, list)):
        raise VariableExtractionError(
            f"Cannot extract {expression!r}: response body is not a JSON object or array."
        )

    current: Any = response_body
    for segment in normalized.split("."):
        if isinstance(current, dict):
            if segment not in current:
                raise VariableExtractionError(
                    f"Key {segment!r} not found while evaluating {expression!r}."
                )
            current = current[segment]
        elif isinstance(current, list):
            if not segment.isdigit():
                raise VariableExtractionError(
                    f"Expected integer list index for {segment!r} in {expression!r}."
                )
            index = int(segment)
            if index < 0 or index >= len(current):
                raise VariableExtractionError(
                    f"List index {index} out of range while evaluating {expression!r}."
                )
            current = current[index]
        else:
            raise VariableExtractionError(
                f"Cannot traverse segment {segment!r} in {expression!r} on scalar value."
            )
    return current


def extract_variable(
    expression: str,
    response_body: Any,
    response_headers: Mapping[str, str] | None = None,
) -> Any:
    """Extract a single value from response_body or response_headers."""
    if not isinstance(expression, str) or not expression.strip():
        raise VariableExtractionError("Extraction expression must be a non-empty string.")

    cleaned = expression.strip()
    if cleaned.lower().startswith(_HEADER_PREFIX):
        header_name = cleaned[len(_HEADER_PREFIX) :].strip()
        return _extract_header(header_name, response_headers)

    return _extract_json_path(cleaned, response_body)


def extract_variables(
    extract_spec: Mapping[str, str],
    response_body: Any,
    response_headers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Extract all variables defined by a TestStep.extract_vars mapping."""
    extracted: dict[str, Any] = {}
    for var_name, expression in extract_spec.items():
        if not isinstance(var_name, str) or not var_name.strip():
            raise VariableExtractionError("Target variable name must be a non-empty string.")
        extracted[var_name] = extract_variable(expression, response_body, response_headers)
    return extracted
