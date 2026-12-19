"""Deterministic sequential HTTP executor for FeatureGuard."""

from collections.abc import Callable, Mapping
import json
import re
import ssl
import time
from typing import Any
from urllib.parse import quote, quote_plus, unquote, urlsplit, urlunsplit

import httpx

from featureguard.models import ExecutionTrace, StepObservation, TestSequence
from featureguard.runner.config import RunnerLimits
from featureguard.runner.pinning import PinnedHTTPTransport
from featureguard.runner.secrets import ResolvedSecretMap
from featureguard.runner.variables import (
    VariableError,
    extract_variables,
    substitute_body,
    substitute_headers,
    substitute_path,
)
from featureguard.safety import (
    DNSResolver,
    ResolvedTarget,
    TargetURLValidationError,
    resolve_and_validate_target,
)


_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})

_SENSITIVE_HEADER_NAMES = frozenset(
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

_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "token",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "private_key",
        "session_id",
        "jwt",
        "bearer",
    }
)

_SENSITIVE_MARKERS = (
    "token",
    "secret",
    "password",
    "passwd",
    "credential",
    "api-key",
    "api_key",
    "apikey",
    "cookie",
    "authorization",
    "private_key",
)
_NON_SENSITIVE_FIELD_NAMES = frozenset({"token_type"})
_ENCODED_CONTROL_OR_BACKSLASH_RE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f|5c)", re.IGNORECASE)


class _ResponseSizeLimitError(ValueError):
    """Raised when a streamed HTTP response exceeds max_response_bytes."""


class _TotalDeadlineExceededError(TimeoutError):
    """Raised when total sequence wall-clock deadline expires during execution."""


class _InvalidStepPathError(TargetURLValidationError):
    """Raised when a TestStep.path violates relative-path safety rules."""


def _is_sensitive_key(name: str) -> bool:
    lowered = name.strip().lower()
    if lowered in _NON_SENSITIVE_FIELD_NAMES:
        return False
    if lowered in _SENSITIVE_HEADER_NAMES or lowered in _SENSITIVE_FIELD_NAMES:
        return True
    return any(marker in lowered for marker in _SENSITIVE_MARKERS)


def _is_sensitive_extraction(var_name: str, expression: str) -> bool:
    if _is_sensitive_key(var_name):
        return True
    cleaned = expression.strip()
    if cleaned.lower().startswith("header:"):
        header_name = cleaned[7:].strip()
        return _is_sensitive_key(header_name)
    normalized = cleaned[2:] if cleaned.startswith("$.") else cleaned
    return any(_is_sensitive_key(segment) for segment in normalized.split("."))


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of headers with sensitive credential values masked."""
    return {
        key: "<REDACTED>" if _is_sensitive_key(key) else value
        for key, value in headers.items()
    }


def _safe_response_headers(
    headers: Mapping[str, str],
    sensitive_values: set[str],
    short_sensitive_values: set[str],
) -> dict[str, str]:
    redacted = redact_headers({str(k): str(v) for k, v in headers.items()})
    return {
        key: (
            val
            if val == "<REDACTED>"
            else _mask_all_known_secrets(
                val,
                sensitive_values,
                short_sensitive_values,
                suppress_unsafe_short="<REDACTED>",
            )
        )
        for key, val in redacted.items()
    }


def redact_body(
    body: Any,
    sensitive_values: set[str] | None = None,
    short_sensitive_values: set[str] | None = None,
) -> Any:
    """Return a copy of parsed response body with sensitive fields and known secrets masked."""
    if isinstance(body, dict):
        return {
            key: "<REDACTED>"
            if _is_sensitive_key(str(key))
            else redact_body(value, sensitive_values, short_sensitive_values)
            for key, value in body.items()
        }
    if isinstance(body, list):
        return [redact_body(item, sensitive_values, short_sensitive_values) for item in body]
    if isinstance(body, str):
        if short_sensitive_values and body in short_sensitive_values:
            return "<REDACTED>"
        if sensitive_values:
            return _mask_known_secrets(body, sensitive_values)
    return body


def _mask_known_secrets(text: str, sensitive_values: set[str]) -> str:
    masked = text
    for secret in sorted(sensitive_values, key=len, reverse=True):
        if secret and secret in masked:
            masked = masked.replace(secret, "<REDACTED>")
    return masked


def _mask_short_secrets_in_path(path: str, short_secrets: set[str]) -> str:
    masked = path
    for secret in sorted(short_secrets, key=len, reverse=True):
        if secret:
            pattern = re.compile(rf"(?<=[/=]){re.escape(secret)}(?=$|[&/?#\s'\"(),;])")
            masked = pattern.sub("<REDACTED>", masked)
    return masked


def _mask_all_known_secrets(
    text: str,
    sensitive_values: set[str],
    short_sensitive_values: set[str] | None = None,
    *,
    suppress_unsafe_short: str | None = None,
) -> str:
    masked = _mask_known_secrets(text, sensitive_values) if sensitive_values else text
    if short_sensitive_values:
        masked = _mask_short_secrets_in_path(masked, short_sensitive_values)
        if suppress_unsafe_short is not None and any(
            s in masked for s in short_sensitive_values if s
        ):
            return suppress_unsafe_short
    return masked


def _register_sensitive_secret(
    secret: str,
    sensitive_values: set[str],
    short_sensitive_values: set[str],
) -> None:
    """Register exact, URL-encoded, and JSON-escaped forms for pre-storage redaction."""
    if not secret:
        return
    candidates = {
        secret,
        quote(secret, safe=""),
        quote_plus(secret),
        json.dumps(secret)[1:-1],
    }
    for candidate in candidates:
        if not candidate:
            continue
        if len(candidate) >= 4:
            sensitive_values.add(candidate)
        else:
            short_sensitive_values.add(candidate)


def _mask_short_secrets_in_header_value(value: str, short_secrets: set[str]) -> str:
    masked = value
    for secret in sorted(short_secrets, key=len, reverse=True):
        if secret:
            pattern = re.compile(
                rf"(?:^|(?<=[\s=:/])){re.escape(secret)}(?=$|[\s&/?#;,'\"()])"
            )
            masked = pattern.sub("<REDACTED>", masked)
    return masked


def _safe_request_summary(
    method: str,
    path: str,
    headers: Mapping[str, str],
    sensitive_values: set[str] | None = None,
    short_sensitive_values: set[str] | None = None,
) -> str:
    safe_path = _mask_known_secrets(path, sensitive_values) if sensitive_values else path
    if short_sensitive_values:
        safe_path = _mask_short_secrets_in_path(safe_path, short_sensitive_values)
    base = f"{method} {safe_path}"
    if not headers:
        return base
    redacted = redact_headers(headers)
    parts: list[str] = []
    for k, v in redacted.items():
        safe_v = _mask_known_secrets(v, sensitive_values) if sensitive_values else v
        if short_sensitive_values and safe_v != "<REDACTED>":
            safe_v = _mask_short_secrets_in_header_value(safe_v, short_sensitive_values)
        parts.append(f"{k}={safe_v}")
    header_desc = ", ".join(parts)
    return f"{base} [{header_desc}]"


def _validate_and_join_path(target: ResolvedTarget, step_path: str) -> tuple[str, str]:
    """Validate a relative step path and join it onto the validated target origin."""
    if not isinstance(step_path, str) or not step_path.strip():
        raise _InvalidStepPathError("Step path must be a non-empty string.")

    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in step_path):
        raise _InvalidStepPathError("Step path must not contain control characters.")

    cleaned = step_path.strip()
    if any(ch.isspace() for ch in cleaned):
        raise _InvalidStepPathError("Step path must not contain whitespace.")

    if "\\" in cleaned:
        raise _InvalidStepPathError("Step path must not contain backslashes.")

    if _ENCODED_CONTROL_OR_BACKSLASH_RE.search(cleaned):
        raise _InvalidStepPathError(
            "Step path must not contain percent-encoded control characters or backslashes."
        )

    if cleaned.startswith("//"):
        raise _InvalidStepPathError("Step path must not be scheme-relative ('//').")

    parsed_step = urlsplit(cleaned)
    if parsed_step.scheme or parsed_step.netloc:
        raise _InvalidStepPathError(
            "Step path must be relative and must not override scheme or host."
        )

    rel_path = parsed_step.path or "/"
    if not rel_path.startswith("/"):
        rel_path = f"/{rel_path}"

    raw_segments = rel_path.split("/")
    decoded_segments = unquote(rel_path).replace("\\", "/").split("/")
    if any(unquote(seg) == ".." for seg in raw_segments) or any(
        seg == ".." for seg in decoded_segments
    ):
        raise _InvalidStepPathError("Step path must not contain '..' traversal segments.")

    base_parsed = urlsplit(target.original_url)
    base_path = base_parsed.path.rstrip("/")
    joined_path = f"{base_path}{rel_path}" if base_path else rel_path

    full_url = urlunsplit(
        (
            target.scheme,
            base_parsed.netloc,
            joined_path,
            parsed_step.query,
            "",
        )
    )
    verified = urlsplit(full_url)
    verified_port = (
        verified.port
        if verified.port is not None
        else (443 if verified.scheme.lower() == "https" else 80)
    )
    verified_host = (verified.hostname or "").lower().rstrip(".")
    if (
        verified.scheme.lower() != target.scheme
        or verified_host != target.hostname
        or verified_port != target.port
    ):
        raise _InvalidStepPathError(
            "Resolved request URL does not match validated target origin."
        )

    display_path = f"{joined_path}?{parsed_step.query}" if parsed_step.query else joined_path
    return full_url, display_path


def _parse_response_payload(raw_bytes: bytes, content_type: str | None) -> Any:
    """Decode response bytes into JSON (if valid) or text, or None when empty."""
    if not raw_bytes:
        return None
    text = raw_bytes.decode("utf-8", errors="replace")
    if content_type and "json" in content_type.lower():
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text
    return text


def _read_bounded_response(
    response: httpx.Response,
    max_bytes: int,
    *,
    deadline: float | None = None,
    clock: Callable[[], float] | None = None,
) -> bytes:
    """Stream response body up to max_bytes and enforce sequence deadline between chunks."""
    content_length = response.headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except ValueError:
            declared_length = None
        if declared_length is not None and declared_length > max_bytes:
            raise _ResponseSizeLimitError(
                f"Response Content-Length ({declared_length} bytes) exceeds "
                f"max_response_bytes ({max_bytes})."
            )

    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        if deadline is not None and clock is not None and clock() > deadline:
            raise _TotalDeadlineExceededError(
                "Total sequence timeout exceeded while reading response body."
            )
        total += len(chunk)
        if total > max_bytes:
            raise _ResponseSizeLimitError(
                f"Response body exceeded max_response_bytes ({max_bytes})."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _prepare_body_kwargs(body: Any) -> dict[str, Any]:
    if body is None:
        return {}
    if isinstance(body, (dict, list)):
        return {"json": body}
    if isinstance(body, str):
        return {"content": body.encode("utf-8")}
    if isinstance(body, bytes):
        return {"content": body}
    return {"json": body}


def run_sequence(
    base_url: str,
    sequence: TestSequence,
    *,
    limits: RunnerLimits | None = None,
    allow_private_network: bool = False,
    allow_loopback: bool = True,
    resolver: DNSResolver | None = None,
    transport: httpx.BaseTransport | None = None,
    ssl_context: ssl.SSLContext | None = None,
    clock: Callable[[], float] | None = None,
    runtime_secrets: ResolvedSecretMap | None = None,
) -> ExecutionTrace:
    """Execute a TestSequence deterministically against a validated target URL."""
    active_limits = limits or RunnerLimits()
    active_clock = clock or time.monotonic
    deadline = active_clock() + active_limits.total_timeout_s

    # Runtime context holds unredacted extracted values and execution-boundary secrets
    # for substitution; sensitive_values / short_sensitive_values ensure evidence stays masked.
    variables: dict[str, Any] = {}
    sensitive_values: set[str] = set()
    short_sensitive_values: set[str] = set()

    if runtime_secrets is not None:
        if not isinstance(runtime_secrets, ResolvedSecretMap):
            raise TypeError("runtime_secrets must be a ResolvedSecretMap or None.")
        for key, secret_val, is_secret in runtime_secrets.iter_execution_items():
            variables[key] = secret_val
            if is_secret:
                _register_sensitive_secret(secret_val, sensitive_values, short_sensitive_values)

    if len(sequence.steps) > active_limits.max_steps_per_sequence:
        return ExecutionTrace(
            sequence_id=sequence.sequence_id,
            observations=[],
            aborted=True,
            abort_reason=(
                f"Sequence has {len(sequence.steps)} steps, exceeding "
                f"max_steps_per_sequence ({active_limits.max_steps_per_sequence})."
            ),
        )

    try:
        target = resolve_and_validate_target(
            base_url,
            allow_private_network=allow_private_network,
            allow_loopback=allow_loopback,
            resolver=resolver,
        )
    except TargetURLValidationError as exc:
        return ExecutionTrace(
            sequence_id=sequence.sequence_id,
            observations=[],
            aborted=True,
            abort_reason=_mask_all_known_secrets(
                str(exc),
                sensitive_values,
                short_sensitive_values,
                suppress_unsafe_short=(
                    f"{type(exc).__name__} (diagnostic suppressed: may contain short runtime secret)."
                ),
            ),
        )

    active_transport = transport or PinnedHTTPTransport(target, ssl_context=ssl_context)
    observations: list[StepObservation] = []

    with httpx.Client(
        transport=active_transport,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        for step in sequence.steps:
            remaining = deadline - active_clock()
            if remaining <= 0:
                reason = (
                    f"Total sequence timeout ({active_limits.total_timeout_s}s) exceeded."
                )
                observations.append(
                    StepObservation(
                        step_id=step.step_id,
                        request_summary=_safe_request_summary(
                            str(step.method).upper(),
                            str(step.path),
                            {},
                            sensitive_values,
                            short_sensitive_values,
                        ),
                        status_matched=None,
                        error=reason,
                    )
                )
                return ExecutionTrace(
                    sequence_id=sequence.sequence_id,
                    observations=observations,
                    aborted=True,
                    abort_reason=reason,
                )

            method = step.method.strip().upper() if isinstance(step.method, str) else ""
            if method not in _ALLOWED_METHODS:
                reason = f"Unsupported HTTP method {step.method!r} in step {step.step_id!r}."
                observations.append(
                    StepObservation(
                        step_id=step.step_id,
                        request_summary=_safe_request_summary(
                            method or "INVALID",
                            str(step.path),
                            {},
                            sensitive_values,
                            short_sensitive_values,
                        ),
                        status_matched=None,
                        error=reason,
                    )
                )
                return ExecutionTrace(
                    sequence_id=sequence.sequence_id,
                    observations=observations,
                    aborted=True,
                    abort_reason=reason,
                )

            try:
                resolved_path = substitute_path(step.path, variables)
                resolved_headers = substitute_headers(step.headers, variables)
                resolved_body = substitute_body(step.body, variables)
                full_url, display_path = _validate_and_join_path(target, resolved_path)
            except (VariableError, _InvalidStepPathError) as exc:
                reason = _mask_all_known_secrets(
                    str(exc),
                    sensitive_values,
                    short_sensitive_values,
                    suppress_unsafe_short=(
                        f"{type(exc).__name__} (diagnostic suppressed: may contain short runtime secret)."
                    ),
                )
                observations.append(
                    StepObservation(
                        step_id=step.step_id,
                        request_summary=_safe_request_summary(
                            method,
                            str(step.path),
                            step.headers,
                            sensitive_values,
                            short_sensitive_values,
                        ),
                        status_matched=None,
                        error=reason,
                    )
                )
                return ExecutionTrace(
                    sequence_id=sequence.sequence_id,
                    observations=observations,
                    aborted=True,
                    abort_reason=reason,
                )

            summary = _safe_request_summary(
                method,
                display_path,
                resolved_headers,
                sensitive_values,
                short_sensitive_values,
            )
            effective_timeout = min(active_limits.request_timeout_s, max(0.001, remaining))
            step_start = active_clock()

            try:
                body_kwargs = _prepare_body_kwargs(resolved_body)
                with client.stream(
                    method,
                    full_url,
                    headers=resolved_headers,
                    timeout=httpx.Timeout(effective_timeout),
                    **body_kwargs,
                ) as response:
                    raw_body = _read_bounded_response(
                        response,
                        active_limits.max_response_bytes,
                        deadline=deadline,
                        clock=active_clock,
                    )
                    status_code = response.status_code
                    response_headers = response.headers
                    content_type = response_headers.get("content-type")
            except (
                httpx.HTTPError,
                TargetURLValidationError,
                _ResponseSizeLimitError,
                _TotalDeadlineExceededError,
            ) as exc:
                latency_ms = max(0.0, (active_clock() - step_start) * 1000.0)
                reason = _mask_all_known_secrets(
                    str(exc),
                    sensitive_values,
                    short_sensitive_values,
                    suppress_unsafe_short=(
                        f"{type(exc).__name__} (diagnostic suppressed: may contain short runtime secret)."
                    ),
                )
                observations.append(
                    StepObservation(
                        step_id=step.step_id,
                        request_summary=summary,
                        status_code=None,
                        response_body=None,
                        latency_ms=latency_ms,
                        status_matched=None,
                        error=reason,
                    )
                )
                return ExecutionTrace(
                    sequence_id=sequence.sequence_id,
                    observations=observations,
                    aborted=True,
                    abort_reason=reason,
                )

            latency_ms = max(0.0, (active_clock() - step_start) * 1000.0)
            parsed_body = _parse_response_payload(raw_body, content_type)
            status_matched = status_code == step.expected_status
            step_error = (
                None
                if status_matched
                else f"Expected status {step.expected_status}, got {status_code}."
            )

            recorded_extracted: dict[str, Any] = {}
            if step.extract_vars:
                try:
                    extracted = extract_variables(
                        step.extract_vars, parsed_body, response_headers
                    )
                except VariableError as exc:
                    reason = _mask_all_known_secrets(
                        str(exc),
                        sensitive_values,
                        short_sensitive_values,
                        suppress_unsafe_short=(
                            f"{type(exc).__name__} (diagnostic suppressed: may contain short runtime secret)."
                        ),
                    )
                    safe_headers = _safe_response_headers(
                        response_headers, sensitive_values, short_sensitive_values
                    )
                    observations.append(
                        StepObservation(
                            step_id=step.step_id,
                            request_summary=summary,
                            status_code=status_code,
                            response_body=redact_body(
                                parsed_body, sensitive_values, short_sensitive_values
                            ),
                            latency_ms=latency_ms,
                            extracted_vars={},
                            error=reason,
                            status_matched=status_matched,
                            response_headers=safe_headers,
                        )
                    )
                    return ExecutionTrace(
                        sequence_id=sequence.sequence_id,
                        observations=observations,
                        aborted=True,
                        abort_reason=reason,
                    )
                variables.update(extracted)
                for var_name, val in extracted.items():
                    expr = step.extract_vars[var_name]
                    if _is_sensitive_extraction(var_name, expr):
                        if isinstance(val, str):
                            if len(val) >= 4:
                                sensitive_values.add(val)
                            elif val:
                                short_sensitive_values.add(val)
                        recorded_extracted[var_name] = "<REDACTED>"
                    else:
                        recorded_extracted[var_name] = redact_body(
                            val, sensitive_values, short_sensitive_values
                        )

            safe_body = redact_body(parsed_body, sensitive_values, short_sensitive_values)
            safe_headers = _safe_response_headers(
                response_headers, sensitive_values, short_sensitive_values
            )
            observations.append(
                StepObservation(
                    step_id=step.step_id,
                    request_summary=summary,
                    status_code=status_code,
                    response_body=safe_body,
                    latency_ms=latency_ms,
                    extracted_vars=recorded_extracted,
                    error=step_error,
                    status_matched=status_matched,
                    response_headers=safe_headers,
                )
            )

    return ExecutionTrace(
        sequence_id=sequence.sequence_id,
        observations=observations,
        aborted=False,
        abort_reason=None,
    )
