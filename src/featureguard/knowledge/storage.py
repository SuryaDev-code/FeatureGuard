"""Safe atomic JSON storage for Project Memory and Shared Knowledge Base (M16.2)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from featureguard.knowledge.config import KnowledgeLimits
from featureguard.knowledge.models import (
    ExperienceRecord,
    KnowledgeItem,
    KnowledgeRevision,
    MemoryScope,
    deserialize_experience_record,
    deserialize_knowledge_item,
    serialize_experience_record,
    serialize_knowledge_item,
)
from featureguard.project.errors import ProjectError
from featureguard.project.models import ArtifactCategory
from featureguard.project.storage import (
    _reparse_kind,
    validate_safe_relative_name,
    write_atomic_json_value,
)


class KnowledgeStorageError(RuntimeError):
    """Raised on unsafe paths, corrupted JSON, or integrity mismatches in M16 storage."""


def _contained_json_path(base_dir: Path, item_id: str, *, label: str) -> Path:
    try:
        safe_id = validate_safe_relative_name(item_id, label=label)
    except ProjectError as exc:
        raise KnowledgeStorageError(str(exc)) from exc
    base_resolved = base_dir.resolve(strict=False)
    target = (base_resolved / f"{safe_id}.json").resolve(strict=False)
    if base_resolved not in target.parents:
        raise KnowledgeStorageError(f"{label} escapes storage directory: {item_id!r}.")
    if target.exists():
        try:
            st = os.lstat(target)
        except OSError as exc:
            raise KnowledgeStorageError(f"Cannot inspect {label}: {type(exc).__name__}.") from exc
        if _reparse_kind(st) is not None:
            raise KnowledgeStorageError(f"Symlink or junction rejected for {label}: {item_id!r}.")
    return target


def _write_json(target: Path, payload: dict[str, Any], *, overwrite: bool) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        write_atomic_json_value(target, payload, overwrite=overwrite)
    except ProjectError as exc:
        raise KnowledgeStorageError(str(exc)) from exc
    return target


def _read_json(target: Path, *, max_bytes: int, label: str) -> dict[str, Any]:
    if not target.is_file():
        raise FileNotFoundError(f"{label} not found: {target.stem!r}.")
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise KnowledgeStorageError(f"Cannot inspect {label}: {type(exc).__name__}.") from exc
    if _reparse_kind(st) is not None:
        raise KnowledgeStorageError(f"Symlink or junction rejected for {label}: {target.stem!r}.")
    if st.st_size > max_bytes:
        raise KnowledgeStorageError(f"{label} exceeds max_json_bytes ({max_bytes}).")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise KnowledgeStorageError(f"Corrupt {label} '{target.stem}': {exc}") from exc
    if not isinstance(raw, dict):
        raise KnowledgeStorageError(f"Invalid {label} '{target.stem}': expected JSON object.")
    return raw


def _list_ids(bucket_dir: Path) -> tuple[str, ...]:
    if not bucket_dir.is_dir():
        return ()
    ids: list[str] = []
    for entry in sorted(bucket_dir.iterdir(), key=lambda p: p.name):
        if entry.suffix != ".json":
            continue
        try:
            st = os.lstat(entry)
        except OSError:
            continue
        if _reparse_kind(st) is not None or not entry.is_file():
            continue
        ids.append(entry.stem)
    return tuple(ids)


class ProjectMemoryStore:
    """Workspace-isolated Project Memory stored under ``<project>/artifacts/memory/``."""

    def __init__(
        self,
        project_root: str | Path,
        *,
        limits: KnowledgeLimits | None = None,
    ) -> None:
        self._base = Path(project_root) / ArtifactCategory.ARTIFACTS.value / "memory"
        self._limits = limits or KnowledgeLimits()

    @property
    def base_dir(self) -> Path:
        return self._base

    def _bucket(self, name: str) -> Path:
        return self._base / name

    def save_experience(self, record: ExperienceRecord, *, overwrite: bool = False) -> Path:
        target = _contained_json_path(
            self._bucket("experiences"), record.experience_id, label="experience_id"
        )
        return _write_json(target, serialize_experience_record(record), overwrite=overwrite)

    def load_experience(self, experience_id: str) -> ExperienceRecord:
        target = _contained_json_path(
            self._bucket("experiences"), experience_id, label="experience_id"
        )
        raw = _read_json(target, max_bytes=self._limits.max_json_bytes, label="ExperienceRecord")
        try:
            return deserialize_experience_record(raw)
        except ValueError as exc:
            raise KnowledgeStorageError(str(exc)) from exc

    def list_experiences(self) -> tuple[str, ...]:
        return _list_ids(self._bucket("experiences"))

    def save_item(self, item: KnowledgeItem, *, overwrite: bool = False) -> Path:
        if item.scope is not MemoryScope.PROJECT_LOCAL:
            raise KnowledgeStorageError("ProjectMemoryStore only accepts PROJECT_LOCAL items.")
        target = _contained_json_path(
            self._bucket("knowledge"), item.knowledge_id, label="knowledge_id"
        )
        return _write_json(target, serialize_knowledge_item(item), overwrite=overwrite)

    def load_item(self, knowledge_id: str) -> KnowledgeItem:
        target = _contained_json_path(
            self._bucket("knowledge"), knowledge_id, label="knowledge_id"
        )
        raw = _read_json(target, max_bytes=self._limits.max_json_bytes, label="KnowledgeItem")
        try:
            item = deserialize_knowledge_item(raw)
        except ValueError as exc:
            raise KnowledgeStorageError(str(exc)) from exc
        if item.scope is not MemoryScope.PROJECT_LOCAL:
            raise KnowledgeStorageError(f"Unexpected scope {item.scope.value!r} in ProjectMemoryStore.")
        return item

    def list_items(self) -> tuple[str, ...]:
        return _list_ids(self._bucket("knowledge"))

    def save_revision(self, revision: KnowledgeRevision) -> Path:
        target = _contained_json_path(
            self._bucket("revisions"), revision.revision_id, label="revision_id"
        )
        return _write_json(target, revision.to_dict(), overwrite=False)

    def list_revisions(self, knowledge_id: str | None = None) -> tuple[KnowledgeRevision, ...]:
        revs: list[KnowledgeRevision] = []
        for rev_id in _list_ids(self._bucket("revisions")):
            target = _contained_json_path(
                self._bucket("revisions"), rev_id, label="revision_id"
            )
            raw = _read_json(target, max_bytes=self._limits.max_json_bytes, label="KnowledgeRevision")
            try:
                rev = KnowledgeRevision.from_dict(raw)
            except ValueError as exc:
                raise KnowledgeStorageError(str(exc)) from exc
            if knowledge_id is None or rev.knowledge_id == knowledge_id:
                revs.append(rev)
        revs.sort(key=lambda r: (r.knowledge_id, r.revision, r.revision_id))
        return tuple(revs)


class SharedKnowledgeStore:
    """Opt-in Shared Engineering Knowledge Base (strictly ``SHARED_GLOBAL`` items)."""

    def __init__(
        self,
        root_dir: str | Path,
        *,
        limits: KnowledgeLimits | None = None,
    ) -> None:
        self._base = Path(root_dir)
        self._limits = limits or KnowledgeLimits()

    @property
    def base_dir(self) -> Path:
        return self._base

    def _bucket(self, name: str) -> Path:
        return self._base / name

    def save_item(self, item: KnowledgeItem, *, overwrite: bool = False) -> Path:
        if item.scope is not MemoryScope.SHARED_GLOBAL:
            raise KnowledgeStorageError("SharedKnowledgeStore only accepts SHARED_GLOBAL items.")
        target = _contained_json_path(
            self._bucket("items"), item.knowledge_id, label="knowledge_id"
        )
        return _write_json(target, serialize_knowledge_item(item), overwrite=overwrite)

    def load_item(self, knowledge_id: str) -> KnowledgeItem:
        target = _contained_json_path(
            self._bucket("items"), knowledge_id, label="knowledge_id"
        )
        raw = _read_json(target, max_bytes=self._limits.max_json_bytes, label="KnowledgeItem")
        try:
            item = deserialize_knowledge_item(raw)
        except ValueError as exc:
            raise KnowledgeStorageError(str(exc)) from exc
        if item.scope is not MemoryScope.SHARED_GLOBAL:
            raise KnowledgeStorageError(f"Unexpected scope {item.scope.value!r} in SharedKnowledgeStore.")
        return item

    def list_items(self) -> tuple[str, ...]:
        return _list_ids(self._bucket("items"))

    def save_revision(self, revision: KnowledgeRevision) -> Path:
        target = _contained_json_path(
            self._bucket("revisions"), revision.revision_id, label="revision_id"
        )
        return _write_json(target, revision.to_dict(), overwrite=False)

    def list_revisions(self, knowledge_id: str | None = None) -> tuple[KnowledgeRevision, ...]:
        revs: list[KnowledgeRevision] = []
        for rev_id in _list_ids(self._bucket("revisions")):
            target = _contained_json_path(
                self._bucket("revisions"), rev_id, label="revision_id"
            )
            raw = _read_json(target, max_bytes=self._limits.max_json_bytes, label="KnowledgeRevision")
            try:
                rev = KnowledgeRevision.from_dict(raw)
            except ValueError as exc:
                raise KnowledgeStorageError(str(exc)) from exc
            if knowledge_id is None or rev.knowledge_id == knowledge_id:
                revs.append(rev)
        revs.sort(key=lambda r: (r.knowledge_id, r.revision, r.revision_id))
        return tuple(revs)
