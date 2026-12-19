"""Application service orchestrating FeatureGuard M16 Knowledge Engine (M16.5)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from featureguard.knowledge import (
    KnowledgeLimits,
    KnowledgePromotionError,
    KnowledgeRevision,
    KnowledgeSanitizationError,
    KnowledgeStorageError,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    PromotionApproval,
    RetrievalQuery,
    RetrievalResult,
    SharedKnowledgeStore,
    default_shared_knowledge_dir,
    deprecate_knowledge_item,
    promote_to_shared,
    retrieve_knowledge,
    retrieve_project_memory,
    retrieve_shared_knowledge,
    revoke_knowledge_item,
)
from featureguard.knowledge.models import KnowledgeItem
from featureguard.project import ProjectError, ProjectNotFoundError, open_project
from featureguard.services.errors import ServiceNotFoundError, ServiceValidationError


class KnowledgeService:
    """Thin service coordinating M16 Project Memory and Shared Knowledge Base.

    Safety invariants:
        - Strictly advisory; never alters M4 verdicts or historical RunRecords.
        - Read operations never mutate stored records.
        - Shared promotion requires explicit PromotionApproval matching exact
          ``knowledge_id`` and ``content_sha256`` and passes strict sanitization.
    """

    def __init__(
        self,
        *,
        shared_dir: str | Path | None = None,
        limits: KnowledgeLimits | None = None,
    ) -> None:
        self._shared_dir = Path(shared_dir) if shared_dir is not None else None
        self._limits = limits or KnowledgeLimits()

    def _shared_store(self) -> SharedKnowledgeStore:
        root = self._shared_dir if self._shared_dir is not None else default_shared_knowledge_dir()
        return SharedKnowledgeStore(root, limits=self._limits)

    def _open_project_store(self, project_root: str | Path) -> tuple[str, str, ProjectMemoryStore]:
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return (
            handle.metadata.project_id,
            handle.metadata.project_name,
            ProjectMemoryStore(handle.root_path, limits=self._limits),
        )

    def list_project_items(self, project_root: str | Path) -> tuple[KnowledgeItem, ...]:
        """List valid project-local items belonging strictly to ``project_root``."""
        project_id, _, store = self._open_project_store(project_root)
        items: list[KnowledgeItem] = []
        for kid in store.list_items():
            try:
                item = store.load_item(kid)
            except (FileNotFoundError, KnowledgeStorageError):
                continue
            if item.provenance.project_id == project_id:
                items.append(item)
        return tuple(items)

    def list_shared_items(self) -> tuple[KnowledgeItem, ...]:
        """List valid ``SHARED_GLOBAL`` items without exposing private project IDs."""
        store = self._shared_store()
        items: list[KnowledgeItem] = []
        for kid in store.list_items():
            try:
                item = store.load_item(kid)
            except (FileNotFoundError, KnowledgeStorageError):
                continue
            if item.scope is MemoryScope.SHARED_GLOBAL and item.provenance.project_id is None:
                items.append(item)
        return tuple(items)

    def list_promotion_candidates(self, project_root: str | Path) -> tuple[KnowledgeItem, ...]:
        """Return project-local items eligible for explicit human-gated promotion."""
        existing_shared = {i.knowledge_id for i in self.list_shared_items()}
        candidates: list[KnowledgeItem] = []
        for item in self.list_project_items(project_root):
            if item.validation_status in {
                KnowledgeValidationStatus.REVOKED,
                KnowledgeValidationStatus.DEPRECATED,
            }:
                continue
            shared_id = f"sh-{item.knowledge_id.removeprefix('ki-')}"
            if shared_id in existing_shared:
                continue
            candidates.append(item)
        return tuple(candidates)

    def show_item(
        self,
        knowledge_id: str,
        *,
        scope: MemoryScope,
        project_root: str | Path | None = None,
    ) -> KnowledgeItem:
        """Load and strictly validate a single knowledge item by scope."""
        try:
            if scope is MemoryScope.PROJECT_LOCAL:
                if project_root is None:
                    raise ServiceValidationError("project_root is required for project_local scope.")
                project_id, _, store = self._open_project_store(project_root)
                item = store.load_item(knowledge_id)
                if item.provenance.project_id != project_id:
                    raise ServiceValidationError(
                        f"Knowledge item '{knowledge_id}' does not belong to this project."
                    )
                return item
            return self._shared_store().load_item(knowledge_id)
        except FileNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def search(
        self,
        query: RetrievalQuery,
        *,
        scope: str = "both",
        project_root: str | Path | None = None,
    ) -> RetrievalResult:
        """Deterministically retrieve advisory knowledge across requested scope(s)."""
        norm_scope = scope.strip().lower()
        if norm_scope not in {"project", "shared", "both"}:
            raise ServiceValidationError(f"Invalid scope {scope!r}; expected project, shared, or both.")
        if norm_scope == "shared":
            return retrieve_shared_knowledge(self._shared_store(), query, limits=self._limits)
        if project_root is None:
            raise ServiceValidationError("project_root is required for project or combined retrieval.")
        project_id, _, proj_store = self._open_project_store(project_root)
        if norm_scope == "project":
            return retrieve_project_memory(
                proj_store,
                query,
                expected_project_id=project_id,
                limits=self._limits,
            )
        return retrieve_knowledge(
            query,
            project_store=proj_store,
            expected_project_id=project_id,
            shared_store=self._shared_store(),
            limits=self._limits,
        )

    def promote(
        self,
        project_root: str | Path,
        knowledge_id: str,
        *,
        approval: PromotionApproval,
        forbidden_project_terms: Sequence[str] = (),
    ) -> KnowledgeItem:
        """Promote one approved, sanitized local item into the Shared Knowledge Base."""
        project_id, project_name, proj_store = self._open_project_store(project_root)
        try:
            item = proj_store.load_item(knowledge_id)
        except FileNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc

        if item.provenance.project_id != project_id:
            raise ServiceValidationError(
                f"Knowledge item '{knowledge_id}' does not belong to this project."
            )

        shared_store = self._shared_store()
        expected_shared_id = f"sh-{item.knowledge_id.removeprefix('ki-')}"
        if expected_shared_id in set(shared_store.list_items()):
            raise ServiceValidationError(
                f"Knowledge item '{knowledge_id}' has already been promoted as '{expected_shared_id}'."
            )

        terms = list(forbidden_project_terms)
        terms.extend([project_id, project_name])
        try:
            return promote_to_shared(
                item,
                approval=approval,
                shared_store=shared_store,
                forbidden_project_terms=terms,
                limits=self._limits,
            )
        except (KnowledgePromotionError, KnowledgeSanitizationError, KnowledgeStorageError) as exc:
            raise ServiceValidationError(str(exc)) from exc

    def history(
        self,
        knowledge_id: str,
        *,
        scope: MemoryScope,
        project_root: str | Path | None = None,
    ) -> tuple[KnowledgeRevision, ...]:
        """Inspect append-only revision history for a knowledge item."""
        try:
            if scope is MemoryScope.PROJECT_LOCAL:
                if project_root is None:
                    raise ServiceValidationError("project_root is required for project_local scope.")
                _, _, store = self._open_project_store(project_root)
                return store.list_revisions(knowledge_id)
            return self._shared_store().list_revisions(knowledge_id)
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def revoke(
        self,
        knowledge_id: str,
        *,
        scope: MemoryScope,
        actor: str,
        reason: str,
        project_root: str | Path | None = None,
    ) -> KnowledgeItem:
        """Reversibly revoke a knowledge item while preserving prior revisions."""
        item = self.show_item(knowledge_id, scope=scope, project_root=project_root)
        store: ProjectMemoryStore | SharedKnowledgeStore
        if scope is MemoryScope.PROJECT_LOCAL:
            assert project_root is not None
            _, _, store = self._open_project_store(project_root)
        else:
            store = self._shared_store()
        try:
            return revoke_knowledge_item(item, store=store, actor=actor, reason=reason)
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def deprecate(
        self,
        knowledge_id: str,
        *,
        scope: MemoryScope,
        actor: str,
        reason: str,
        project_root: str | Path | None = None,
    ) -> KnowledgeItem:
        """Reversibly deprecate a knowledge item while preserving prior revisions."""
        item = self.show_item(knowledge_id, scope=scope, project_root=project_root)
        store: ProjectMemoryStore | SharedKnowledgeStore
        if scope is MemoryScope.PROJECT_LOCAL:
            assert project_root is not None
            _, _, store = self._open_project_store(project_root)
        else:
            store = self._shared_store()
        try:
            return deprecate_knowledge_item(item, store=store, actor=actor, reason=reason)
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc
