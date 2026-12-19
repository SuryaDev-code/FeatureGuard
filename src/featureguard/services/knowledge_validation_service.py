"""Application service for FeatureGuard M17 Knowledge Validation & Review (M17.7)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path

from featureguard.knowledge import (
    VALIDATION_SCHEMA_VERSION,
    ApplicabilityContext,
    ContradictionRecord,
    CurrentEnvironmentContext,
    FreshnessApplicabilityResult,
    KnowledgeStorageError,
    MemoryScope,
    ProjectMemoryStore,
    ReliabilityState,
    ReviewActionKind,
    SharedKnowledgeStore,
    ValidationAssessment,
    ValidationObservation,
    ValidationOverlayStore,
    ValidationReviewDecision,
    build_validation_assessment,
    default_shared_knowledge_dir,
    detect_contradictions,
    evaluate_freshness_and_applicability,
    reopen_contradiction as _reopen_contradiction,
    resolve_contradiction as _resolve_contradiction,
)
from featureguard.project import ProjectError, ProjectNotFoundError, open_project
from featureguard.services.errors import ServiceNotFoundError, ServiceValidationError
from featureguard.services.knowledge_service import KnowledgeService


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _short_sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


_ACTION_NEW_STATE: dict[ReviewActionKind, ReliabilityState] = {
    ReviewActionKind.VALIDATE: ReliabilityState.VALIDATED,
    ReviewActionKind.REJECT: ReliabilityState.REJECTED,
    ReviewActionKind.RESOLVE_CONTRADICTION: ReliabilityState.VALIDATED,
    ReviewActionKind.CONFIRM_CONTRADICTION: ReliabilityState.DISPUTED,
    ReviewActionKind.MARK_CONTEXT_DEPENDENT: ReliabilityState.VALIDATED,
    ReviewActionKind.MARK_STALE: ReliabilityState.STALE,
    ReviewActionKind.RESTORE: ReliabilityState.UNVALIDATED,
}


class KnowledgeValidationService:
    """Thin service coordinating M17.2–M17.6 validation overlay operations.

    Strictly separate from M16 KnowledgeItem storage and M4 verification verdicts.
    """

    def __init__(
        self,
        *,
        shared_dir: str | Path | None = None,
        knowledge_service: KnowledgeService | None = None,
    ) -> None:
        self._shared_dir = Path(shared_dir) if shared_dir is not None else None
        self._knowledge = knowledge_service or KnowledgeService(shared_dir=shared_dir)

    def _overlay_store(
        self,
        scope: MemoryScope,
        project_root: str | Path | None,
    ) -> ValidationOverlayStore:
        if scope is MemoryScope.PROJECT_LOCAL:
            if project_root is None:
                raise ServiceValidationError("project_root is required for project_local scope.")
            try:
                handle = open_project(project_root)
            except ProjectNotFoundError as exc:
                raise ServiceNotFoundError(str(exc)) from exc
            except ProjectError as exc:
                raise ServiceValidationError(str(exc)) from exc
            return ValidationOverlayStore(ProjectMemoryStore(handle.root_path).base_dir)
        root = self._shared_dir if self._shared_dir is not None else default_shared_knowledge_dir()
        return ValidationOverlayStore(SharedKnowledgeStore(root).base_dir)

    def list_observations(
        self,
        knowledge_id: str,
        *,
        scope: MemoryScope,
        project_root: str | Path | None = None,
    ) -> tuple[ValidationObservation, ...]:
        self._knowledge.show_item(knowledge_id, scope=scope, project_root=project_root)
        try:
            return self._overlay_store(scope, project_root).list_observations(knowledge_id)
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def show_assessment(
        self,
        knowledge_id: str,
        *,
        scope: MemoryScope,
        project_root: str | Path | None = None,
    ) -> ValidationAssessment:
        self._knowledge.show_item(knowledge_id, scope=scope, project_root=project_root)
        try:
            return self._overlay_store(scope, project_root).load_assessment(knowledge_id)
        except FileNotFoundError as exc:
            raise ServiceNotFoundError(f"No validation assessment found for '{knowledge_id}'.") from exc
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def assess(
        self,
        knowledge_id: str,
        *,
        scope: MemoryScope,
        project_root: str | Path | None = None,
        is_stale: bool = False,
        is_incompatible: bool = False,
        revalidation_suggested: bool = False,
    ) -> ValidationAssessment:
        item = self._knowledge.show_item(knowledge_id, scope=scope, project_root=project_root)
        store = self._overlay_store(scope, project_root)
        try:
            observations = store.list_observations(knowledge_id)
            contradictions = store.list_contradictions(knowledge_id)
            reviews = sorted(
                (
                    r
                    for r in store.list_reviews(knowledge_id)
                    if r.knowledge_content_sha256 == item.content_sha256
                ),
                key=lambda r: (r.recorded_at, r.review_id),
            )
            human_validated = False
            for rev in reviews:
                if rev.action is ReviewActionKind.VALIDATE:
                    human_validated = True
                elif rev.action in {ReviewActionKind.REJECT, ReviewActionKind.RESTORE}:
                    human_validated = False
            assessment = build_validation_assessment(
                item,
                observations,
                contradictions=contradictions,
                human_validated=human_validated,
                is_stale=is_stale,
                is_incompatible=is_incompatible,
                revalidation_suggested=revalidation_suggested,
            )
            store.save_assessment(assessment, overwrite=True)
            return assessment
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def detect_and_list_contradictions(
        self,
        knowledge_id: str,
        *,
        scope: MemoryScope,
        project_root: str | Path | None = None,
    ) -> tuple[ContradictionRecord, ...]:
        self._knowledge.show_item(knowledge_id, scope=scope, project_root=project_root)
        store = self._overlay_store(scope, project_root)
        try:
            existing = {c.contradiction_id: c for c in store.list_contradictions(knowledge_id)}
            detected = detect_contradictions(knowledge_id, store.list_observations(knowledge_id))
            for ctr in detected:
                if ctr.contradiction_id not in existing:
                    store.save_contradiction(ctr, overwrite=False)
                    existing[ctr.contradiction_id] = ctr
            return tuple(sorted(existing.values(), key=lambda c: c.contradiction_id))
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def resolve_contradiction(
        self,
        contradiction_id: str,
        *,
        knowledge_id: str,
        scope: MemoryScope,
        reviewer_id: str,
        reason: str,
        project_root: str | Path | None = None,
    ) -> ContradictionRecord:
        item = self._knowledge.show_item(knowledge_id, scope=scope, project_root=project_root)
        store = self._overlay_store(scope, project_root)
        try:
            records = {c.contradiction_id: c for c in store.list_contradictions(knowledge_id)}
            if contradiction_id not in records:
                raise ServiceNotFoundError(
                    f"Contradiction '{contradiction_id}' not found for '{knowledge_id}'."
                )
            return _resolve_contradiction(
                records[contradiction_id],
                knowledge_content_sha256=item.content_sha256,
                reviewer_id=reviewer_id,
                resolution_note=reason,
                store=store,
            )
        except (ValueError, KnowledgeStorageError) as exc:
            raise ServiceValidationError(str(exc)) from exc

    def reopen_contradiction(
        self,
        contradiction_id: str,
        *,
        knowledge_id: str,
        scope: MemoryScope,
        reviewer_id: str,
        reason: str,
        project_root: str | Path | None = None,
    ) -> ContradictionRecord:
        item = self._knowledge.show_item(knowledge_id, scope=scope, project_root=project_root)
        store = self._overlay_store(scope, project_root)
        try:
            records = {c.contradiction_id: c for c in store.list_contradictions(knowledge_id)}
            if contradiction_id not in records:
                raise ServiceNotFoundError(
                    f"Contradiction '{contradiction_id}' not found for '{knowledge_id}'."
                )
            return _reopen_contradiction(
                records[contradiction_id],
                knowledge_content_sha256=item.content_sha256,
                reviewer_id=reviewer_id,
                reason=reason,
                store=store,
            )
        except (ValueError, KnowledgeStorageError) as exc:
            raise ServiceValidationError(str(exc)) from exc

    def evaluate_freshness(
        self,
        knowledge_id: str,
        current_context: CurrentEnvironmentContext,
        *,
        scope: MemoryScope,
        project_root: str | Path | None = None,
        superseded_by_id: str | None = None,
    ) -> FreshnessApplicabilityResult:
        item = self._knowledge.show_item(knowledge_id, scope=scope, project_root=project_root)
        store = self._overlay_store(scope, project_root)
        try:
            observations = store.list_observations(knowledge_id)
            contradictions = store.list_contradictions(knowledge_id)
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc
        if observations:
            hist_ctx = observations[-1].context
        elif item.framework_tags:
            hist_ctx = ApplicabilityContext(framework=item.framework_tags[0])
        else:
            hist_ctx = ApplicabilityContext(framework="unknown")
        return evaluate_freshness_and_applicability(
            item,
            hist_ctx,
            current_context,
            observations=observations,
            contradictions=contradictions,
            superseded_by_id=superseded_by_id,
        )

    def record_review(
        self,
        knowledge_id: str,
        *,
        action: ReviewActionKind,
        scope: MemoryScope,
        reviewer_id: str,
        reason: str,
        project_root: str | Path | None = None,
        content_sha256: str | None = None,
    ) -> ValidationReviewDecision:
        if not reviewer_id.strip() or not reason.strip():
            raise ServiceValidationError("reviewer_id and reason must be non-empty.")
        item = self._knowledge.show_item(knowledge_id, scope=scope, project_root=project_root)
        if content_sha256 is not None and content_sha256 != item.content_sha256:
            raise ServiceValidationError(
                f"Stale review hash for '{knowledge_id}': expected {item.content_sha256}."
            )
        store = self._overlay_store(scope, project_root)
        try:
            prev_state = store.load_assessment(knowledge_id).reliability_state
        except FileNotFoundError:
            prev_state = ReliabilityState.UNVALIDATED
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc

        # REQUEST_REVALIDATION records the request in history WITHOUT changing state or confidence.
        new_state = (
            prev_state
            if action is ReviewActionKind.REQUEST_REVALIDATION
            else _ACTION_NEW_STATE.get(action, prev_state)
        )
        ts = _utc_now()
        decision = ValidationReviewDecision(
            review_id=f"rev-{_short_sha(f'{knowledge_id}:{action.value}:{reviewer_id}:{ts}')}",
            schema_version=VALIDATION_SCHEMA_VERSION,
            knowledge_id=knowledge_id,
            knowledge_content_sha256=item.content_sha256,
            action=action,
            previous_state=prev_state,
            new_state=new_state,
            reviewer_id=reviewer_id.strip(),
            reason=reason.strip(),
            recorded_at=ts,
        )
        try:
            store.save_review(decision)
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return decision

    def history(
        self,
        knowledge_id: str,
        *,
        scope: MemoryScope,
        project_root: str | Path | None = None,
    ) -> tuple[ValidationReviewDecision, ...]:
        self._knowledge.show_item(knowledge_id, scope=scope, project_root=project_root)
        try:
            return self._overlay_store(scope, project_root).list_reviews(knowledge_id)
        except KnowledgeStorageError as exc:
            raise ServiceValidationError(str(exc)) from exc
