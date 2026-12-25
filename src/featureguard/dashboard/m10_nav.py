"""Bounded, thread-safe snapshot cache & safe source excerpts for M10.9.

Preserves exact group-to-record-index membership without mutating M10 analysis
results and without relying on diagnostic_id uniqueness. Reuses existing
reparse-point detection from ``featureguard.project.storage``.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import secrets
import stat
import threading
from typing import Any

from featureguard.code_intel.diagnostic_summary import (
    _grouping_spec,
    _make_group_id,
)
from featureguard.project.storage import _reparse_kind

MAX_RETAINED_SNAPSHOTS = 4
MAX_SOURCE_FILE_BYTES = 256 * 1024
MAX_EXCERPT_LINES = 11
MAX_EXCERPT_CHARS = 2_000
MAX_CONTEXT_LINES = 5
MAX_PAGE_LIMIT = 50


def _build_group_membership(
    stage_id: str,
    diagnostics: tuple[Any, ...],
) -> dict[str, tuple[int, ...]]:
    """Map ``group_id -> tuple[record_index, ...]`` deterministically."""
    buckets: dict[str, list[int]] = {}
    for idx, diag in enumerate(diagnostics):
        code = str(getattr(diag, "code", None) or "DIAGNOSTIC").strip()
        grouping_key, _cls, _prom = _grouping_spec(stage_id, diag)
        gid = _make_group_id(stage_id, code, grouping_key)
        buckets.setdefault(gid, []).append(idx)
    return {gid: tuple(indices) for gid, indices in buckets.items()}


def _extract_module_hashes(codebase_index: Any) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for mod in getattr(codebase_index, "modules", ()) or ():
        rel = getattr(mod, "relative_path", None)
        sha = getattr(mod, "file_sha256", None) or getattr(mod, "sha256", None)
        if isinstance(rel, str) and rel and isinstance(sha, str) and len(sha) == 64:
            hashes[rel.replace("\\", "/")] = sha.lower()
    return hashes


@dataclass(frozen=True)
class DeepAnalysisSnapshot:
    """Immutable in-memory reference to one M10 deep analysis run."""

    snapshot_id: str
    source_id: str
    source_root: Path
    pipeline_sha256: str
    stage_diagnostics: dict[str, tuple[Any, ...]]
    stage_group_indices: dict[str, dict[str, tuple[int, ...]]]
    module_hashes: dict[str, str]


class DeepAnalysisSnapshotStore:
    """Thread-safe FIFO-bounded store retaining at most ``max_snapshots`` entries."""

    def __init__(self, *, max_snapshots: int = MAX_RETAINED_SNAPSHOTS) -> None:
        if isinstance(max_snapshots, bool) or not isinstance(max_snapshots, int) or max_snapshots <= 0:
            raise ValueError("max_snapshots must be a positive integer.")
        self._max_snapshots = max_snapshots
        self._lock = threading.Lock()
        self._items: OrderedDict[str, DeepAnalysisSnapshot] = OrderedDict()

    def create(
        self,
        *,
        source_id: str,
        source_root: Path,
        result: Any,
    ) -> DeepAnalysisSnapshot:
        """Register a completed M10 result under a fresh opaque snapshot ID."""
        stage_diags: dict[str, tuple[Any, ...]] = {
            "codebase_index": tuple(result.codebase_index.diagnostics),
            "call_graph": tuple(result.call_graph.diagnostics),
            "data_flow": tuple(result.data_flow.diagnostics),
            "exec_paths": tuple(result.exec_paths.diagnostics),
            "evidence_mapping": (
                tuple(getattr(result.evidence_mapping, "diagnostics", ()))
                if result.evidence_mapping is not None
                else ()
            ),
        }
        stage_groups = {
            sid: _build_group_membership(sid, diags)
            for sid, diags in stage_diags.items()
        }
        snapshot_id = f"snap-{secrets.token_urlsafe(16)}"
        snap = DeepAnalysisSnapshot(
            snapshot_id=snapshot_id,
            source_id=source_id,
            source_root=source_root.resolve(strict=True),
            pipeline_sha256=str(result.pipeline_sha256),
            stage_diagnostics=stage_diags,
            stage_group_indices=stage_groups,
            module_hashes=_extract_module_hashes(result.codebase_index),
        )
        with self._lock:
            self._items[snapshot_id] = snap
            while len(self._items) > self._max_snapshots:
                self._items.popitem(last=False)
        return snap

    def get(self, snapshot_id: str) -> DeepAnalysisSnapshot | None:
        with self._lock:
            return self._items.get(snapshot_id)

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


def _norm_rel_parts(relative_path: str) -> tuple[str, ...] | None:
    if not isinstance(relative_path, str):
        return None
    raw = relative_path.strip().replace("\\", "/")
    if not raw or "\x00" in raw or raw.startswith("/") or ":" in raw.split("/", 1)[0]:
        return None
    parts = tuple(p for p in raw.split("/") if p and p != ".")
    if not parts or any(p == ".." for p in parts):
        return None
    return parts


def read_safe_source_excerpt(
    source_root: Path,
    relative_path: str,
    line: int | None,
    *,
    expected_sha256: str | None = None,
    context: int = MAX_CONTEXT_LINES,
) -> dict[str, Any]:
    """Safely read a bounded, hash-checked source excerpt strictly inside ``source_root``."""
    safe_rel = relative_path.replace("\\", "/") if isinstance(relative_path, str) else ""
    base = {
        "relative_path": safe_rel,
        "diagnostic_line": line,
        "start_line": None,
        "end_line": None,
        "lines": [],
    }
    if isinstance(line, bool) or not isinstance(line, int) or line <= 0:
        return {**base, "status": "no_line_number", "message": "Diagnostic has no valid line number."}

    parts = _norm_rel_parts(relative_path)
    if parts is None:
        return {
            **base,
            "status": "blocked_unsafe_path",
            "message": "Diagnostic path is not a safe relative path within the registered source root.",
        }

    try:
        root_resolved = source_root.resolve(strict=True)
        root_st = os.lstat(root_resolved)
        if _reparse_kind(root_st) is not None or not stat.S_ISDIR(root_st.st_mode):
            return {**base, "status": "blocked_unsafe_path", "message": "Registered source root is not a safe directory."}
    except OSError:
        return {**base, "status": "unavailable", "message": "Registered source root is unavailable."}

    # Walk every path component with lstat BEFORE resolving so symlinks/junctions are rejected.
    cur = root_resolved
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return {**base, "status": "unavailable", "message": "Source file does not exist."}
        except OSError:
            return {**base, "status": "unavailable", "message": "Source file cannot be accessed."}
        if _reparse_kind(st) is not None:
            return {
                **base,
                "status": "blocked_unsafe_path",
                "message": "Refused to read through a symlink, junction, or reparse point.",
            }
        is_last = idx == len(parts) - 1
        if is_last:
            if not stat.S_ISREG(st.st_mode):
                return {**base, "status": "blocked_unsafe_path", "message": "Target path is not a regular file."}
            if st.st_size > MAX_SOURCE_FILE_BYTES:
                return {**base, "status": "unavailable", "message": "Source file exceeds 256 KiB safety limit."}
        elif not stat.S_ISDIR(st.st_mode):
            return {**base, "status": "blocked_unsafe_path", "message": "Intermediate path component is not a directory."}

    try:
        final_resolved = cur.resolve(strict=True)
        if not final_resolved.is_relative_to(root_resolved):
            return {**base, "status": "blocked_unsafe_path", "message": "Path escapes registered source root."}
        raw_bytes = final_resolved.read_bytes()
    except OSError:
        return {**base, "status": "unavailable", "message": "Source file could not be read."}

    if len(raw_bytes) > MAX_SOURCE_FILE_BYTES:
        return {**base, "status": "unavailable", "message": "Source file exceeds 256 KiB safety limit."}

    if expected_sha256 is not None:
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha.lower() != expected_sha256.lower():
            return {
                **base,
                "status": "modified_since_analysis",
                "message": "Source file hash differs from the analyzed snapshot; rerun M10 Deep Analysis.",
            }
        status = "ok"
        message = "Source excerpt matches analyzed snapshot hash."
    else:
        status = "verification_unavailable"
        message = "No analysis-time file hash available; cannot confirm source is unchanged."

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return {**base, "status": "unavailable", "message": "Source file is not valid UTF-8."}

    all_lines = text.splitlines()
    if line > len(all_lines):
        return {**base, "status": "unavailable", "message": "Diagnostic line number exceeds current file length."}

    ctx = max(0, min(int(context), MAX_CONTEXT_LINES))
    start = max(1, line - ctx)
    end = min(len(all_lines), line + ctx)
    if (end - start + 1) > MAX_EXCERPT_LINES:
        end = start + MAX_EXCERPT_LINES - 1

    excerpt_lines: list[dict[str, Any]] = []
    char_budget = MAX_EXCERPT_CHARS
    for lineno in range(start, end + 1):
        content = all_lines[lineno - 1]
        if len(content) > char_budget:
            content = content[:char_budget]
        char_budget -= len(content)
        excerpt_lines.append({"line": lineno, "text": content, "is_target": lineno == line})
        if char_budget <= 0:
            end = lineno
            break

    return {
        "status": status,
        "message": message,
        "relative_path": "/".join(parts),
        "diagnostic_line": line,
        "start_line": start,
        "end_line": end,
        "lines": excerpt_lines,
    }
