"""Defensive static filesystem scanner for FeatureGuard Code Intelligence (M5)."""

from dataclasses import dataclass
import hashlib
import io
import os
from pathlib import Path
import stat
import tokenize

from featureguard.code_intel.config import ScannerLimits
from featureguard.code_intel.models import FileRecord, ScanIssue, ScanIssueSeverity


_IO_REPARSE_TAG_SYMLINK = getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C)
_IO_REPARSE_TAG_MOUNT_POINT = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)

_FILE_ATTRIBUTE_OFFLINE = getattr(stat, "FILE_ATTRIBUTE_OFFLINE", 0x1000)
_FILE_ATTRIBUTE_RECALL_ON_OPEN = getattr(stat, "FILE_ATTRIBUTE_RECALL_ON_OPEN", 0x00040000)
_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = getattr(
    stat, "FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS", 0x00400000
)
_CLOUD_RECALL_MASK = (
    _FILE_ATTRIBUTE_OFFLINE
    | _FILE_ATTRIBUTE_RECALL_ON_OPEN
    | _FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)
_READ_CHUNK_BYTES = 65536


class CodeScanError(ValueError):
    """Raised when scanner root validation or configuration fails fatally."""


@dataclass(frozen=True)
class ScannedFile:
    """Internal immutable representation of a scanned Python file and decoded source."""

    file_record: FileRecord
    source_text: str
    encoding: str


@dataclass(frozen=True)
class ScanResult:
    """Internal immutable result produced by scan_project for M5.3 AST consumption."""

    root_label: str
    scanned_files: tuple[ScannedFile, ...] = ()
    issues: tuple[ScanIssue, ...] = ()
    truncated: bool = False
    snapshot_consistent: bool = True


def _reparse_kind(st: os.stat_result) -> str | None:
    """Return 'symlink', 'junction', or None based on POSIX/Windows lstat attributes."""
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    tag = getattr(st, "st_reparse_tag", 0)
    if tag == _IO_REPARSE_TAG_SYMLINK:
        return "symlink"
    if tag == _IO_REPARSE_TAG_MOUNT_POINT:
        return "junction"
    return None


def _is_cloud_placeholder(st: os.stat_result) -> bool:
    """Return True when Windows file attributes indicate offline/recall-on-access hydration."""
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _CLOUD_RECALL_MASK)


def _read_bounded_bytes(stream: io.BufferedReader, limit: int) -> bytes:
    """Read up to ``limit`` bytes safely, handling short reads without unbounded allocation."""
    chunks: list[bytes] = []
    total = 0
    while total < limit:
        chunk = stream.read(min(_READ_CHUNK_BYTES, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _is_consistent_file_metadata(pre_stat: os.stat_result, post_stat: os.stat_result) -> bool:
    """Verify regular-file type, inode/device identity, size, and mtime match between lstat and fstat."""
    if not stat.S_ISREG(post_stat.st_mode):
        return False
    if pre_stat.st_ino and post_stat.st_ino:
        if (post_stat.st_dev, post_stat.st_ino) != (pre_stat.st_dev, pre_stat.st_ino):
            return False
    if post_stat.st_size != pre_stat.st_size:
        return False
    if post_stat.st_mtime_ns != pre_stat.st_mtime_ns:
        return False
    return True


def _validate_root(root_path: str | Path) -> tuple[Path, str]:
    raw = Path(root_path)
    try:
        root_lstat = os.lstat(raw)
    except OSError as exc:
        raise CodeScanError(f"Cannot access project root: {type(exc).__name__}.") from exc

    reparse = _reparse_kind(root_lstat)
    if reparse is not None:
        raise CodeScanError(f"Project root must not be a {reparse}.")
    if _is_cloud_placeholder(root_lstat):
        raise CodeScanError("Project root requires cloud hydration and cannot be scanned safely.")
    if not stat.S_ISDIR(root_lstat.st_mode):
        raise CodeScanError("Project root must be an existing directory.")

    resolved = raw.resolve(strict=True)
    label = resolved.name or str(resolved)
    return resolved, label


def scan_project(
    root_path: str | Path,
    limits: ScannerLimits | None = None,
) -> ScanResult:
    """Safely discover and read eligible Python source files under ``root_path``."""
    active_limits = limits if limits is not None else ScannerLimits()
    if not isinstance(active_limits, ScannerLimits):
        raise CodeScanError("limits must be a ScannerLimits instance.")

    root_resolved, root_label = _validate_root(root_path)

    scanned_files: list[ScannedFile] = []
    issues: list[ScanIssue] = []
    truncated = False
    snapshot_consistent = True
    candidate_count = 0
    total_bytes_read = 0

    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(root_resolved)
        depth = 0 if rel_dir == Path(".") else len(rel_dir.parts)

        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname.startswith(".") or dirname in active_limits.ignored_dirs:
                continue
            child_dir = current_dir / dirname
            rel_posix = child_dir.relative_to(root_resolved).as_posix()
            try:
                dir_stat = os.lstat(child_dir)
            except OSError as exc:
                issues.append(
                    ScanIssue(rel_posix, "IO_ERROR", ScanIssueSeverity.SKIPPED, type(exc).__name__)
                )
                continue

            reparse = _reparse_kind(dir_stat)
            if reparse == "symlink":
                issues.append(
                    ScanIssue(rel_posix, "SYMLINK_SKIPPED", ScanIssueSeverity.SKIPPED, "Symlink directory skipped.")
                )
                continue
            if reparse == "junction":
                issues.append(
                    ScanIssue(rel_posix, "JUNCTION_SKIPPED", ScanIssueSeverity.SKIPPED, "Junction directory skipped.")
                )
                continue
            if _is_cloud_placeholder(dir_stat):
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "CLOUD_HYDRATION_SKIPPED",
                        ScanIssueSeverity.SKIPPED,
                        "Cloud placeholder directory skipped.",
                    )
                )
                continue
            if depth >= active_limits.max_depth:
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "DEPTH_EXCEEDED",
                        ScanIssueSeverity.SKIPPED,
                        f"Directory exceeds max_depth ({active_limits.max_depth}).",
                    )
                )
                continue
            try:
                if not child_dir.resolve(strict=True).is_relative_to(root_resolved):
                    issues.append(
                        ScanIssue(
                            rel_posix,
                            "PATH_OUTSIDE_ROOT",
                            ScanIssueSeverity.SKIPPED,
                            "Directory resolves outside project root.",
                        )
                    )
                    continue
            except OSError as exc:
                issues.append(
                    ScanIssue(rel_posix, "IO_ERROR", ScanIssueSeverity.SKIPPED, type(exc).__name__)
                )
                continue
            kept_dirs.append(dirname)

        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname.startswith(".") or not fname.endswith(".py"):
                continue

            file_path = current_dir / fname
            rel_posix = file_path.relative_to(root_resolved).as_posix()

            candidate_count += 1
            if candidate_count > active_limits.max_files:
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "MAX_FILES_EXCEEDED",
                        ScanIssueSeverity.SKIPPED,
                        f"Reached max_files limit ({active_limits.max_files}).",
                    )
                )
                truncated = True
                break

            try:
                pre_stat = os.lstat(file_path)
            except OSError as exc:
                issues.append(
                    ScanIssue(rel_posix, "IO_ERROR", ScanIssueSeverity.SKIPPED, type(exc).__name__)
                )
                continue

            reparse = _reparse_kind(pre_stat)
            if reparse == "symlink":
                issues.append(
                    ScanIssue(rel_posix, "SYMLINK_SKIPPED", ScanIssueSeverity.SKIPPED, "Symlink file skipped.")
                )
                continue
            if reparse == "junction":
                issues.append(
                    ScanIssue(rel_posix, "JUNCTION_SKIPPED", ScanIssueSeverity.SKIPPED, "Junction file skipped.")
                )
                continue
            if _is_cloud_placeholder(pre_stat):
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "CLOUD_HYDRATION_SKIPPED",
                        ScanIssueSeverity.SKIPPED,
                        "Cloud placeholder file skipped.",
                    )
                )
                continue
            if not stat.S_ISREG(pre_stat.st_mode):
                issues.append(
                    ScanIssue(rel_posix, "IO_ERROR", ScanIssueSeverity.SKIPPED, "Not a regular file.")
                )
                continue

            try:
                if not file_path.resolve(strict=True).is_relative_to(root_resolved):
                    issues.append(
                        ScanIssue(
                            rel_posix,
                            "PATH_OUTSIDE_ROOT",
                            ScanIssueSeverity.SKIPPED,
                            "File resolves outside project root.",
                        )
                    )
                    continue
            except OSError as exc:
                issues.append(
                    ScanIssue(rel_posix, "IO_ERROR", ScanIssueSeverity.SKIPPED, type(exc).__name__)
                )
                continue

            remaining = active_limits.max_total_bytes - total_bytes_read
            if remaining <= 0:
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "TOTAL_BYTES_EXCEEDED",
                        ScanIssueSeverity.SKIPPED,
                        f"Reached max_total_bytes limit ({active_limits.max_total_bytes}).",
                    )
                )
                truncated = True
                break

            if pre_stat.st_size > active_limits.max_file_bytes:
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "FILE_TOO_LARGE",
                        ScanIssueSeverity.SKIPPED,
                        f"File size ({pre_stat.st_size} bytes) exceeds max_file_bytes ({active_limits.max_file_bytes}).",
                    )
                )
                continue

            if pre_stat.st_size > remaining:
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "TOTAL_BYTES_EXCEEDED",
                        ScanIssueSeverity.SKIPPED,
                        f"File exceeds remaining total byte budget ({remaining} bytes).",
                    )
                )
                truncated = True
                break

            read_cap = min(active_limits.max_file_bytes + 1, remaining + 1)
            try:
                with open(file_path, "rb") as stream:
                    raw_bytes = _read_bounded_bytes(stream, read_cap)
                    post_stat = os.fstat(stream.fileno())
            except OSError as exc:
                issues.append(
                    ScanIssue(rel_posix, "IO_ERROR", ScanIssueSeverity.SKIPPED, type(exc).__name__)
                )
                continue

            total_bytes_read += len(raw_bytes)

            if not _is_consistent_file_metadata(pre_stat, post_stat):
                snapshot_consistent = False
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "FILE_MODIFIED_DURING_SCAN",
                        ScanIssueSeverity.WARNING,
                        "File changed during scan and was discarded.",
                    )
                )
                continue

            if len(raw_bytes) > active_limits.max_file_bytes:
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "FILE_TOO_LARGE",
                        ScanIssueSeverity.SKIPPED,
                        f"File exceeds max_file_bytes ({active_limits.max_file_bytes}).",
                    )
                )
                continue

            if len(raw_bytes) > remaining:
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "TOTAL_BYTES_EXCEEDED",
                        ScanIssueSeverity.SKIPPED,
                        f"Project total byte budget ({active_limits.max_total_bytes}) exhausted.",
                    )
                )
                truncated = True
                break

            if post_stat.st_size != len(raw_bytes):
                snapshot_consistent = False
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "FILE_MODIFIED_DURING_SCAN",
                        ScanIssueSeverity.WARNING,
                        "Read byte count did not match file size and was discarded.",
                    )
                )
                continue

            if b"\x00" in raw_bytes:
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "BINARY_FILE",
                        ScanIssueSeverity.SKIPPED,
                        "File contains NUL bytes and was skipped as binary.",
                    )
                )
                continue

            try:
                encoding, _ = tokenize.detect_encoding(io.BytesIO(raw_bytes).readline)
                source_text = raw_bytes.decode(encoding, errors="strict")
            except (LookupError, UnicodeDecodeError, SyntaxError) as exc:
                issues.append(
                    ScanIssue(
                        rel_posix,
                        "ENCODING_ERROR",
                        ScanIssueSeverity.SKIPPED,
                        f"Failed to decode source encoding: {type(exc).__name__}.",
                    )
                )
                continue

            digest = hashlib.sha256(raw_bytes).hexdigest()
            line_count = len(source_text.splitlines())
            record = FileRecord(
                relative_path=rel_posix,
                file_sha256=digest,
                size_bytes=len(raw_bytes),
                line_count=line_count,
            )
            scanned_files.append(
                ScannedFile(file_record=record, source_text=source_text, encoding=encoding)
            )

        if truncated:
            break

    return ScanResult(
        root_label=root_label,
        scanned_files=tuple(scanned_files),
        issues=tuple(issues),
        truncated=truncated,
        snapshot_consistent=snapshot_consistent,
    )
