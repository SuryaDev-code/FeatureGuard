"""Strict allowlist-based sanitizer for Shared Knowledge promotion (M16.3.3).

Design invariant:
    If safety cannot be positively established, this module RAISES
    ``KnowledgeSanitizationError``. It never silently mutates or strips text
    and then pretends the altered item is unchanged.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import re
from typing import Any

from featureguard.knowledge.config import KnowledgeLimits
from featureguard.knowledge.models import KnowledgeItem

# Allowed printable characters for abstracted shared knowledge text (ASCII + common punctuation/arrows)
_SAFE_TEXT_RE = re.compile(r"^[\x20-\x7E\u2013\u2014\u2192]+$")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{4,}")),
    ("api_key_prefix", re.compile(r"\b(?:sk|pk|ghp|gho|ghs|glpat|xoxb|xoxp|AKIA)[_-]?[A-Za-z0-9]{10,}\b")),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|authorization)\s*[:=]\s*\S+"
        ),
    ),
    ("env_reference", re.compile(r"\benv:[A-Za-z_][A-Za-z0-9_]*\b")),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt_like", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")),
)

_URL_OR_IP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("url", re.compile(r"(?i)\b(?:https?|ftp|file|ssh)://\S+")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("ipv6_loopback_or_ula", re.compile(r"(?i)(?:(?<![0-9a-f:])(?:fc|fd|fe80)[0-9a-f:]{1,}|::1\b)")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)

_ABS_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_abs_path", re.compile(r"(?i)\b[A-Z]:\\[^\s\"']+")),
    ("unc_path", re.compile(r"\\\\[A-Za-z0-9._-]+\\[^\s\"']+")),
    ("posix_abs_path", re.compile(r"(?:^|[\s'\"(\[])/(?:home|Users|tmp|var|etc|opt|root|srv|proc|sys)/[^\s\"')]*")),
)

_SOURCE_CODE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("code_fence", re.compile(r"```")),
    ("python_def_or_class", re.compile(r"(?m)(?:^|[\s;])(?:async\s+def|def|class)\s+[A-Za-z_][A-Za-z0-9_]*\s*[(:]")),
    ("python_import", re.compile(r"(?m)(?:^|[\s;])(?:import\s+[A-Za-z_]|from\s+[A-Za-z_.][A-Za-z0-9_.]*\s+import\s+)")),
    ("exception_traceback", re.compile(r"(?i)\bTraceback \(most recent call last\)")),
)


class KnowledgeSanitizationError(ValueError):
    """Raised when a knowledge item or payload fails strict shared-safety validation."""


def validate_shared_text(
    text: str,
    *,
    field_name: str = "text",
    max_len: int = 2_000,
    forbidden_terms: Sequence[str] = (),
) -> str:
    """Validate a single text string for safe inclusion in ``SHARED_GLOBAL`` storage."""
    if not isinstance(text, str):
        raise KnowledgeSanitizationError(f"{field_name} must be a string.")
    if not text.strip():
        raise KnowledgeSanitizationError(f"{field_name} must not be empty.")
    if len(text) > max_len:
        raise KnowledgeSanitizationError(
            f"{field_name} exceeds maximum length ({max_len})."
        )
    if "\n" in text or "\r" in text or "\t" in text or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise KnowledgeSanitizationError(
            f"{field_name} must be single-line text without control characters."
        )
    if not _SAFE_TEXT_RE.match(text):
        raise KnowledgeSanitizationError(
            f"{field_name} contains disallowed characters outside the safe allowlist."
        )

    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            raise KnowledgeSanitizationError(
                f"{field_name} rejected: contains sensitive pattern ({label})."
            )
    for label, pattern in _URL_OR_IP_PATTERNS:
        if pattern.search(text):
            raise KnowledgeSanitizationError(
                f"{field_name} rejected: contains network/contact identifier ({label})."
            )
    for label, pattern in _ABS_PATH_PATTERNS:
        if pattern.search(text):
            raise KnowledgeSanitizationError(
                f"{field_name} rejected: contains absolute filesystem path ({label})."
            )
    for label, pattern in _SOURCE_CODE_PATTERNS:
        if pattern.search(text):
            raise KnowledgeSanitizationError(
                f"{field_name} rejected: contains raw source code or traceback ({label})."
            )

    lowered = text.lower()
    for term in forbidden_terms:
        cleaned = str(term).strip()
        if cleaned and len(cleaned) >= 3 and cleaned.lower() in lowered:
            raise KnowledgeSanitizationError(
                f"{field_name} rejected: contains project-specific identifier."
            )

    return text


def validate_payload_for_sharing(
    payload: Any,
    *,
    field_name: str = "payload",
    forbidden_terms: Sequence[str] = (),
    max_depth: int = 8,
    _depth: int = 0,
) -> None:
    """Recursively inspect nested JSON structures and reject any unsafe content."""
    if _depth > max_depth:
        raise KnowledgeSanitizationError(f"{field_name} exceeds maximum nesting depth ({max_depth}).")
    if payload is None or isinstance(payload, (bool, int, float)):
        return
    if isinstance(payload, str):
        validate_shared_text(payload, field_name=field_name, forbidden_terms=forbidden_terms)
        return
    if isinstance(payload, Mapping):
        for k, v in payload.items():
            if not isinstance(k, str):
                raise KnowledgeSanitizationError(f"{field_name} contains non-string mapping key.")
            validate_shared_text(k, field_name=f"{field_name}.<key>", forbidden_terms=forbidden_terms)
            validate_payload_for_sharing(
                v,
                field_name=f"{field_name}.{k}",
                forbidden_terms=forbidden_terms,
                max_depth=max_depth,
                _depth=_depth + 1,
            )
        return
    if isinstance(payload, (list, tuple)):
        for idx, item in enumerate(payload):
            validate_payload_for_sharing(
                item,
                field_name=f"{field_name}[{idx}]",
                forbidden_terms=forbidden_terms,
                max_depth=max_depth,
                _depth=_depth + 1,
            )
        return
    raise KnowledgeSanitizationError(
        f"{field_name} contains unsupported type {type(payload).__name__}."
    )


def validate_knowledge_item_for_sharing(
    item: KnowledgeItem,
    *,
    forbidden_project_terms: Sequence[str] = (),
    limits: KnowledgeLimits | None = None,
) -> None:
    """Strictly validate every human-readable field of ``item`` before shared promotion."""
    active_limits = limits or KnowledgeLimits()
    terms = list(forbidden_project_terms)
    if item.provenance.project_id:
        terms.append(item.provenance.project_id)

    validate_shared_text(
        item.title,
        field_name="title",
        max_len=active_limits.max_title_len,
        forbidden_terms=terms,
    )
    validate_shared_text(
        item.summary,
        field_name="summary",
        max_len=active_limits.max_summary_len,
        forbidden_terms=terms,
    )
    for idx, tag in enumerate(item.pattern_tags):
        validate_shared_text(tag, field_name=f"pattern_tags[{idx}]", max_len=64, forbidden_terms=terms)
    for idx, tag in enumerate(item.framework_tags):
        validate_shared_text(tag, field_name=f"framework_tags[{idx}]", max_len=64, forbidden_terms=terms)
    for idx, chk in enumerate(item.recommended_checks):
        validate_shared_text(
            chk,
            field_name=f"recommended_checks[{idx}]",
            max_len=active_limits.max_summary_len,
            forbidden_terms=terms,
        )
    for idx, lim in enumerate(item.limitations):
        validate_shared_text(
            lim,
            field_name=f"limitations[{idx}]",
            max_len=active_limits.max_summary_len,
            forbidden_terms=terms,
        )
