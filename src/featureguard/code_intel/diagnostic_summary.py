"""Deterministic, read-only M10 diagnostic aggregation summary (M10.8 / M10.8.1).

Pure presentation/summary layer over existing M10 stage diagnostics.
Never mutates, suppresses, deletes, or replaces original diagnostic collections.
Lexical classifications describe observable syntax patterns only and never prove
symbol resolution or runtime behaviour.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import re
from typing import Any

_MAX_EXAMPLES = 3
_MAX_SAMPLE_IDS = 10
_MAX_AFFECTED_FILES = 25
_DEFAULT_MAX_GROUPS = 25

# Narrowly scoped extraction anchored on recognized M10 diagnostic suffixes so
# embedded single quotes (e.g. bucket['examples_set'].add(message)) do not truncate
# the expression early and unrelated trailing prose is never captured.
_CALL_EXTRACT_RE = re.compile(
    r"^Call '(.+)' (?:is unresolved\b|could not be statically resolved\b)"
)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_PYTHON_BUILTIN_NAMES = frozenset(
    {
        "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes",
        "callable", "chr", "classmethod", "complex", "delattr", "dict", "dir",
        "divmod", "enumerate", "eval", "exec", "filter", "float", "format",
        "frozenset", "getattr", "globals", "hasattr", "hash", "hex", "id",
        "input", "int", "isinstance", "issubclass", "iter", "len", "list",
        "locals", "map", "max", "min", "next", "object", "oct", "open", "ord",
        "pow", "print", "property", "range", "repr", "reversed", "round", "set",
        "setattr", "slice", "sorted", "staticmethod", "str", "sum", "super",
        "tuple", "type", "vars", "zip",
    }
)
_PROMINENT_CODES = frozenset(
    {
        "FUNCTION_EXPR_LIMIT_EXCEEDED",
        "MAX_PATHS_PER_ENTRY_EXCEEDED",
        "FUNCTION_EXPANSION_LIMIT_EXCEEDED",
        "INTERPROC_DEPTH_EXCEEDED",
    }
)
_HIGH_SEVERITIES = frozenset({"error", "fatal", "critical", "high"})
_SEVERITY_RANK = {
    "info": 1,
    "skipped": 2,
    "warning": 3,
    "warn": 3,
    "error": 4,
    "high": 4,
    "critical": 5,
    "fatal": 5,
}


@dataclass(frozen=True)
class DiagnosticGroup:
    """Immutable deterministic summary of equivalent M10 diagnostics."""

    group_id: str
    stage_id: str
    code: str
    severity: str
    prominent: bool
    occurrence_count: int
    grouping_key: str
    classification: str | None
    representative_examples: tuple[str, ...]
    affected_files: tuple[str, ...]
    sample_diagnostic_ids: tuple[str, ...]
    affected_file_total: int = 0
    affected_files_truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "stage_id": self.stage_id,
            "code": self.code,
            "severity": self.severity,
            "prominent": self.prominent,
            "occurrence_count": self.occurrence_count,
            "grouping_key": self.grouping_key,
            "classification": self.classification,
            "representative_examples": list(self.representative_examples),
            "affected_files": list(self.affected_files),
            "affected_file_count": len(self.affected_files),
            "affected_file_total": self.affected_file_total,
            "affected_files_truncated": self.affected_files_truncated,
            "sample_diagnostic_ids": list(self.sample_diagnostic_ids),
        }


@dataclass(frozen=True)
class DiagnosticAggregationSummary:
    """Bounded deterministic summary with explicit truncation/omission metadata."""

    stage_id: str
    total_diagnostics: int
    total_groups: int
    returned_groups: int
    omitted_groups: int
    truncated: bool
    groups: tuple[DiagnosticGroup, ...]
    samples_are_bounded: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage_id": self.stage_id,
            "total_diagnostics": self.total_diagnostics,
            "total_groups": self.total_groups,
            "returned_groups": self.returned_groups,
            "omitted_groups": self.omitted_groups,
            "truncated": self.truncated,
            "samples_are_bounded": self.samples_are_bounded,
            "groups": [g.to_dict() for g in self.groups],
        }


def _severity_str(diag: Any) -> str:
    raw = getattr(diag, "severity", None)
    if raw is None:
        return "warning"
    val = raw.value if hasattr(raw, "value") else str(raw)
    return val.strip().lower() or "warning"


def extract_unresolved_call_expr(message: str) -> str | None:
    """Extract the call expression from a recognized unresolved-call diagnostic message."""
    if not isinstance(message, str):
        return None
    match = _CALL_EXTRACT_RE.match(message.strip())
    if not match:
        return None
    expr = match.group(1).strip()
    return expr or None


def _classify_call_with_token(message: str) -> tuple[str, str]:
    """Return ``(syntax_classification, normalized_group_token)`` without claiming resolution."""
    expr = extract_unresolved_call_expr(message)
    if expr is None:
        return "unclassified_call_pattern", message.strip()

    callee = _extract_callee_prefix(expr)
    if "." in callee:
        attr_name = callee.rsplit(".", 1)[1].strip()
        if _IDENT_RE.match(attr_name):
            return "attribute_call_pattern", attr_name
        return "attribute_call_pattern", callee
    if callee in _PYTHON_BUILTIN_NAMES:
        return "builtin_name_pattern", callee
    return "unclassified_call_pattern", callee


def _extract_callee_prefix(expr: str) -> str:
    """Return the callee text before the outermost call argument list."""
    depth = 0
    for idx, ch in enumerate(expr):
        if ch in "[(":
            if ch == "(" and depth == 0:
                return expr[:idx].strip()
            depth += 1
        elif ch in "])":
            depth = max(0, depth - 1)
    return expr.strip()


def classify_unresolved_call_syntax(message: str) -> str:
    """Classify an unresolved-call diagnostic strictly by observable syntax pattern.

    Does NOT prove symbol resolution, runtime behaviour, or target existence.
    """
    classification, _token = _classify_call_with_token(message)
    return classification


def _make_group_id(stage_id: str, code: str, grouping_key: str) -> str:
    digest = hashlib.sha256(f"{stage_id}|{code}|{grouping_key}".encode("utf-8")).hexdigest()[:12]
    return f"dg-{digest}"


def _grouping_spec(
    stage_id: str,
    diag: Any,
) -> tuple[str, str | None, bool]:
    """Return ``(grouping_key, classification, prominent)`` deterministically."""
    code = str(getattr(diag, "code", None) or "DIAGNOSTIC").strip()
    severity = _severity_str(diag)
    message = str(getattr(diag, "message", "") or "").strip()
    rel_path = str(getattr(diag, "relative_path", "") or "").strip()
    diag_id = str(getattr(diag, "diagnostic_id", "") or "").strip()

    # Higher-severity diagnostics always remain individually visible.
    if severity in _HIGH_SEVERITIES:
        return f"individual|{code}|{severity}|{diag_id or rel_path}", None, True

    if code in {"UNRESOLVED_CALL_FLOW", "UNRESOLVED_CALL_IN_PATH"}:
        cls, token = _classify_call_with_token(message)
        if cls == "builtin_name_pattern":
            return f"syntax|{code}|{severity}|{cls}|builtin:{token}", cls, False
        if cls == "attribute_call_pattern":
            return f"syntax|{code}|{severity}|{cls}|attribute_name:{token}", cls, False
        return f"syntax|{code}|{severity}|{cls}|expr:{token}", cls, False

    if code == "LOOP_BOUNDED":
        return f"loop|{code}|{severity}|{message}", "bounded_loop_assumption", False

    if code in _PROMINENT_CODES:
        return f"limit|{code}|{severity}|{rel_path}|{message}", "resource_limit_pattern", True

    # Conservative default for unknown codes: never merge solely by message similarity.
    return f"unknown|{code}|{severity}|{rel_path}|{diag_id or message}", None, False


def aggregate_stage_diagnostics(
    stage_id: str,
    diagnostics: Sequence[Any],
    *,
    max_groups: int = _DEFAULT_MAX_GROUPS,
) -> DiagnosticAggregationSummary:
    """Aggregate M10 diagnostics deterministically without mutating original evidence."""
    if isinstance(max_groups, bool) or not isinstance(max_groups, int) or max_groups <= 0:
        raise ValueError("max_groups must be a positive integer.")

    buckets: dict[tuple[str, str], dict[str, Any]] = {}
    total_diagnostics = 0

    for diag in diagnostics or ():
        total_diagnostics += 1
        code = str(getattr(diag, "code", None) or "DIAGNOSTIC").strip()
        severity = _severity_str(diag)
        message = str(getattr(diag, "message", "") or "").strip()
        rel_path = str(getattr(diag, "relative_path", "") or "").strip()
        diag_id = str(getattr(diag, "diagnostic_id", "") or "").strip()

        grouping_key, classification, prominent = _grouping_spec(stage_id, diag)
        bkey = (code, grouping_key)
        bucket = buckets.get(bkey)
        if bucket is None:
            bucket = {
                "code": code,
                "severity": severity,
                "prominent": prominent,
                "count": 0,
                "grouping_key": grouping_key,
                "classification": classification,
                "examples": [],
                "examples_set": set(),
                "files": set(),
                "ids": set(),
            }
            buckets[bkey] = bucket

        bucket["count"] += 1
        if _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK.get(bucket["severity"], 0):
            bucket["severity"] = severity
        if prominent:
            bucket["prominent"] = True
        if message and message not in bucket["examples_set"] and len(bucket["examples"]) < _MAX_EXAMPLES:
            bucket["examples_set"].add(message)
            bucket["examples"].append(message[:240])
        if rel_path:
            bucket["files"].add(rel_path)
        if diag_id:
            bucket["ids"].add(diag_id)

    groups: list[DiagnosticGroup] = []
    for bucket in buckets.values():
        gid = _make_group_id(stage_id, bucket["code"], bucket["grouping_key"])
        sorted_files = sorted(bucket["files"])
        total_files = len(sorted_files)
        bounded_files = tuple(sorted_files[:_MAX_AFFECTED_FILES])
        groups.append(
            DiagnosticGroup(
                group_id=gid,
                stage_id=stage_id,
                code=bucket["code"],
                severity=bucket["severity"],
                prominent=bucket["prominent"],
                occurrence_count=bucket["count"],
                grouping_key=bucket["grouping_key"],
                classification=bucket["classification"],
                representative_examples=tuple(bucket["examples"]),
                affected_files=bounded_files,
                sample_diagnostic_ids=tuple(sorted(bucket["ids"])[:_MAX_SAMPLE_IDS]),
                affected_file_total=total_files,
                affected_files_truncated=total_files > len(bounded_files),
            )
        )

    groups.sort(key=lambda g: (not g.prominent, -g.occurrence_count, g.code, g.group_id))
    total_groups = len(groups)
    returned = tuple(groups[:max_groups])
    omitted = max(0, total_groups - len(returned))
    return DiagnosticAggregationSummary(
        stage_id=stage_id,
        total_diagnostics=total_diagnostics,
        total_groups=total_groups,
        returned_groups=len(returned),
        omitted_groups=omitted,
        truncated=omitted > 0,
        groups=returned,
        samples_are_bounded=True,
    )
