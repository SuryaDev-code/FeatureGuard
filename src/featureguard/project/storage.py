"""Safe filesystem path containment and atomic JSON persistence (M8.1)."""

from collections.abc import Mapping, Sequence
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any

from featureguard.project.errors import ProjectPathSecurityError, ProjectStorageError
from featureguard.project.models import (
    PROJECT_SCHEMA_VERSION,
    ArtifactCategory,
    ArtifactInfo,
)


DEFAULT_MAX_JSON_BYTES = 4 * 1024 * 1024
_IO_REPARSE_TAG_SYMLINK = getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C)
_IO_REPARSE_TAG_MOUNT_POINT = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
_ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DRIVE_OR_UNC_RE = re.compile(r"^(?:[A-Za-z]:|\\\\|//)")


def _reparse_kind(st: os.stat_result) -> str | None:
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    tag = getattr(st, "st_reparse_tag", 0)
    if tag == _IO_REPARSE_TAG_SYMLINK:
        return "symlink"
    if tag == _IO_REPARSE_TAG_MOUNT_POINT:
        return "junction"
    return None


def validate_safe_relative_name(name: str, *, label: str = "artifact name") -> str:
    """Validate a single-segment safe filename without traversal, drive prefixes, or separators."""
    if not isinstance(name, str) or not name:
        raise ProjectPathSecurityError(f"{label} must be a non-empty string.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise ProjectPathSecurityError(f"{label} must not contain control characters.")
    if _DRIVE_OR_UNC_RE.match(name) or os.path.isabs(name):
        raise ProjectPathSecurityError(f"{label} must not be an absolute, drive, or UNC path.")
    if "/" in name or "\\" in name or ".." in name:
        raise ProjectPathSecurityError(f"{label} must be a single safe filename without separators or '..'.")
    if not _ARTIFACT_NAME_RE.match(name):
        raise ProjectPathSecurityError(
            f"Unsafe {label} {name!r}: expected 1-128 alphanumeric/._- characters."
        )
    return name


def validate_project_root_dir(root_path: str | Path, *, must_exist: bool = True) -> Path:
    """Validate project root directory without following symlinks or junctions."""
    if not isinstance(root_path, (str, Path)):
        raise ProjectPathSecurityError("root_path must be a str or Path.")
    raw_str = str(root_path)
    if not raw_str.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_str):
        raise ProjectPathSecurityError("Invalid project root path.")
    raw = Path(root_path)
    if must_exist:
        try:
            st = os.lstat(raw)
        except OSError as exc:
            raise ProjectPathSecurityError(
                f"Cannot access project root: {type(exc).__name__}."
            ) from exc
        reparse = _reparse_kind(st)
        if reparse is not None:
            raise ProjectPathSecurityError(f"Project root must not be a {reparse}.")
        if not stat.S_ISDIR(st.st_mode):
            raise ProjectPathSecurityError("Project root must be a directory.")
        return raw.resolve(strict=True)
    return raw.resolve(strict=False)


def resolve_contained_path(
    project_root: Path,
    category: ArtifactCategory,
    artifact_name: str,
) -> Path:
    """Resolve an artifact path strictly inside ``project_root / category.value``."""
    if not isinstance(category, ArtifactCategory):
        raise ProjectPathSecurityError("category must be an ArtifactCategory.")
    root_resolved = validate_project_root_dir(project_root, must_exist=True)
    safe_name = validate_safe_relative_name(artifact_name)
    filename = safe_name if safe_name.endswith(".json") else f"{safe_name}.json"

    cat_dir = root_resolved / category.value
    try:
        cat_stat = os.lstat(cat_dir)
    except OSError as exc:
        raise ProjectPathSecurityError(
            f"Project category directory {category.value!r} is missing or inaccessible."
        ) from exc
    if _reparse_kind(cat_stat) is not None or not stat.S_ISDIR(cat_stat.st_mode):
        raise ProjectPathSecurityError(
            f"Project category {category.value!r} must be a real directory."
        )
    cat_resolved = cat_dir.resolve(strict=True)
    try:
        cat_resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ProjectPathSecurityError("Category directory escapes project root.") from exc

    target = cat_resolved / filename
    try:
        target.relative_to(cat_resolved)
    except ValueError as exc:
        raise ProjectPathSecurityError("Artifact path escapes category directory.") from exc
    return target


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ProjectStorageError(f"Duplicate JSON key {k!r} is not allowed.")
        out[k] = v
    return out


def parse_strict_json_bytes(
    raw_bytes: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_JSON_BYTES,
) -> dict[str, Any]:
    """Decode strict UTF-8 JSON object without duplicate keys or NaN/Inf."""
    if len(raw_bytes) > max_bytes:
        raise ProjectStorageError(
            f"JSON content ({len(raw_bytes)} bytes) exceeds max_bytes ({max_bytes})."
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProjectStorageError("JSON file is not valid UTF-8.") from exc
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)
    except ProjectStorageError:
        raise
    except ValueError as exc:
        raise ProjectStorageError(f"Malformed JSON content: {exc}") from exc
    if not isinstance(data, dict):
        raise ProjectStorageError("Root JSON value must be a JSON object.")
    return data


def read_strict_json_file(
    file_path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_JSON_BYTES,
) -> dict[str, Any]:
    """Safely open and parse a regular, non-symlink JSON file within ``max_bytes``."""
    try:
        pre_stat = os.lstat(file_path)
    except OSError as exc:
        raise ProjectStorageError(
            f"Cannot access JSON file {file_path.name!r}: {type(exc).__name__}."
        ) from exc

    reparse = _reparse_kind(pre_stat)
    if reparse is not None:
        raise ProjectPathSecurityError(f"Refusing to read {reparse}: {file_path.name!r}.")
    if not stat.S_ISREG(pre_stat.st_mode):
        raise ProjectPathSecurityError(f"Expected regular file, got non-regular entry: {file_path.name!r}.")
    if pre_stat.st_size > max_bytes:
        raise ProjectStorageError(
            f"JSON file {file_path.name!r} ({pre_stat.st_size} bytes) exceeds max_bytes ({max_bytes})."
        )

    try:
        with open(file_path, "rb") as handle:
            post_stat = os.fstat(handle.fileno())
            if not stat.S_ISREG(post_stat.st_mode):
                raise ProjectPathSecurityError("File changed to non-regular type during open.")
            if pre_stat.st_ino and post_stat.st_ino:
                if (post_stat.st_dev, post_stat.st_ino) != (pre_stat.st_dev, pre_stat.st_ino):
                    raise ProjectPathSecurityError("File replaced between validation and open.")
            raw_bytes = handle.read(max_bytes + 1)
    except ProjectStorageError:
        raise
    except OSError as exc:
        raise ProjectStorageError(
            f"Failed reading JSON file {file_path.name!r}: {type(exc).__name__}."
        ) from exc

    return parse_strict_json_bytes(raw_bytes, max_bytes=max_bytes)


def write_atomic_text_file(
    file_path: Path,
    content: str,
    *,
    overwrite: bool = False,
    suffix: str = ".txt",
) -> None:
    """Write UTF-8 text atomically via os.replace with symlink and overwrite checks."""
    if not isinstance(content, str):
        raise ProjectStorageError("Text content must be a string.")
    _write_atomic_bytes(file_path, content.encode("utf-8"), overwrite=overwrite, suffix=suffix)


def _write_atomic_bytes(
    file_path: Path,
    encoded: bytes,
    *,
    overwrite: bool = False,
    suffix: str = ".tmp",
) -> None:
    if file_path.exists() or os.path.lexists(file_path):
        try:
            st = os.lstat(file_path)
            if _reparse_kind(st) is not None:
                raise ProjectPathSecurityError(
                    f"Refusing to overwrite symlink/junction at {file_path.name!r}."
                )
            if stat.S_ISDIR(st.st_mode):
                raise ProjectPathSecurityError(
                    f"Refusing to overwrite directory at {file_path.name!r}."
                )
        except OSError:
            pass
        if not overwrite:
            raise ProjectStorageError(
                f"Output file {file_path.name!r} already exists and overwrite=False."
            )

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=file_path.parent,
            prefix=".fg_tmp_",
            suffix=suffix,
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(encoded)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, file_path)
        tmp_path = None
    except OSError as exc:
        raise ProjectStorageError(
            f"Atomic write failed for {file_path.name!r}: {type(exc).__name__}."
        ) from exc
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def write_atomic_json_value(
    file_path: Path,
    payload: Mapping[str, Any] | Sequence[Any],
    *,
    overwrite: bool = False,
) -> None:
    """Deterministically serialize a JSON object/array as UTF-8 and write atomically via os.replace."""
    if isinstance(payload, Mapping):
        serializable: dict[str, Any] | list[Any] = dict(payload)
    elif isinstance(payload, Sequence) and not isinstance(payload, (str, bytes, bytearray)):
        serializable = list(payload)
    else:
        raise ProjectStorageError("JSON payload must be a mapping or sequence.")

    try:
        encoded = json.dumps(
            serializable,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProjectStorageError(f"Failed to serialize JSON payload: {exc}") from exc

    _write_atomic_bytes(file_path, encoded, overwrite=overwrite, suffix=".json")


def write_atomic_json_file(
    file_path: Path,
    payload: Mapping[str, Any],
    *,
    overwrite: bool = False,
) -> None:
    """Deterministically serialize ``payload`` as UTF-8 JSON and write atomically via os.replace."""
    if not isinstance(payload, Mapping):
        raise ProjectStorageError("JSON payload must be a mapping.")
    write_atomic_json_value(file_path, payload, overwrite=overwrite)


def save_artifact(
    project_root: Path,
    category: ArtifactCategory,
    artifact_name: str,
    payload: Mapping[str, Any],
    *,
    schema_version: str = PROJECT_SCHEMA_VERSION,
    overwrite: bool = False,
) -> Path:
    """Save a versioned JSON artifact inside ``category`` without overwriting by default."""
    target = resolve_contained_path(project_root, category, artifact_name)
    envelope = {
        "artifact_name": validate_safe_relative_name(artifact_name),
        "category": category.value,
        "payload": dict(payload),
        "schema_version": schema_version,
    }
    write_atomic_json_file(target, envelope, overwrite=overwrite)
    return target


def load_artifact(
    project_root: Path,
    category: ArtifactCategory,
    artifact_name: str,
    *,
    expected_schema_version: str = PROJECT_SCHEMA_VERSION,
    max_bytes: int = DEFAULT_MAX_JSON_BYTES,
) -> dict[str, Any]:
    """Load and validate a versioned JSON artifact envelope from ``category``."""
    target = resolve_contained_path(project_root, category, artifact_name)
    data = read_strict_json_file(target, max_bytes=max_bytes)
    if data.get("schema_version") != expected_schema_version:
        raise ProjectStorageError(
            f"Unsupported artifact schema_version {data.get('schema_version')!r}."
        )
    if data.get("category") != category.value:
        raise ProjectStorageError(
            f"Artifact category mismatch: expected {category.value!r}, got {data.get('category')!r}."
        )
    payload = data.get("payload")
    if not isinstance(payload, dict):
        raise ProjectStorageError("Artifact envelope missing object 'payload'.")
    return payload


def artifact_exists(
    project_root: Path,
    category: ArtifactCategory,
    artifact_name: str,
) -> bool:
    """Return True if a regular, non-symlink JSON artifact exists in ``category``."""
    target = resolve_contained_path(project_root, category, artifact_name)
    if not os.path.lexists(target):
        return False
    st = os.lstat(target)
    return _reparse_kind(st) is None and stat.S_ISREG(st.st_mode)


def list_artifacts(
    project_root: Path,
    category: ArtifactCategory,
) -> tuple[ArtifactInfo, ...]:
    """Deterministically list valid regular JSON artifacts inside ``category``."""
    if not isinstance(category, ArtifactCategory):
        raise ProjectPathSecurityError("category must be an ArtifactCategory.")
    root_resolved = validate_project_root_dir(project_root, must_exist=True)
    cat_dir = root_resolved / category.value
    cat_stat = os.lstat(cat_dir)
    if _reparse_kind(cat_stat) is not None or not stat.S_ISDIR(cat_stat.st_mode):
        raise ProjectPathSecurityError(f"Category {category.value!r} must be a real directory.")

    items: list[ArtifactInfo] = []
    for entry in sorted(cat_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith(".") or not entry.name.endswith(".json"):
            continue
        st = os.lstat(entry)
        if _reparse_kind(st) is not None or not stat.S_ISREG(st.st_mode):
            continue
        stem = entry.name[:-5]
        items.append(
            ArtifactInfo(
                category=category,
                name=stem,
                relative_path=f"{category.value}/{entry.name}",
                size_bytes=st.st_size,
            )
        )
    return tuple(items)
