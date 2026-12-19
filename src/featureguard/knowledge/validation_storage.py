"""Additive atomic JSON storage for M17 validation overlay records."""

from __future__ import annotations

from pathlib import Path

from featureguard.knowledge.config import KnowledgeLimits
from featureguard.knowledge.storage import (
    KnowledgeStorageError,
    _contained_json_path,
    _list_ids,
    _read_json,
    _write_json,
)
from featureguard.knowledge.validation_models import (
    ContradictionRecord,
    ValidationAssessment,
    ValidationObservation,
    ValidationReviewDecision,
)


class ValidationOverlayStore:
    """Stores M17 validation overlay records under ``<memory_root>/validation/``.

    Never mutates M16 ``KnowledgeItem`` files or ``content_sha256`` fingerprints.
    """

    def __init__(
        self,
        memory_root: str | Path,
        *,
        limits: KnowledgeLimits | None = None,
    ) -> None:
        self._base = Path(memory_root) / "validation"
        self._limits = limits or KnowledgeLimits()

    @property
    def base_dir(self) -> Path:
        return self._base

    def _bucket(self, name: str) -> Path:
        return self._base / name

    def save_observation(self, obs: ValidationObservation, *, overwrite: bool = False) -> Path:
        target = _contained_json_path(self._bucket("observations"), obs.observation_id, label="observation_id")
        return _write_json(target, obs.to_dict(), overwrite=overwrite)

    def list_observations(self, knowledge_id: str | None = None) -> tuple[ValidationObservation, ...]:
        items: list[ValidationObservation] = []
        for oid in _list_ids(self._bucket("observations")):
            target = _contained_json_path(self._bucket("observations"), oid, label="observation_id")
            raw = _read_json(target, max_bytes=self._limits.max_json_bytes, label="ValidationObservation")
            try:
                obs = ValidationObservation.from_dict(raw)
            except ValueError as exc:
                raise KnowledgeStorageError(str(exc)) from exc
            if knowledge_id is None or obs.knowledge_id == knowledge_id:
                items.append(obs)
        return tuple(items)

    def save_assessment(self, assessment: ValidationAssessment, *, overwrite: bool = True) -> Path:
        target = _contained_json_path(self._bucket("assessments"), assessment.knowledge_id, label="assessment_id")
        return _write_json(target, assessment.to_dict(), overwrite=overwrite)

    def load_assessment(self, knowledge_id: str) -> ValidationAssessment:
        target = _contained_json_path(self._bucket("assessments"), knowledge_id, label="assessment_id")
        raw = _read_json(target, max_bytes=self._limits.max_json_bytes, label="ValidationAssessment")
        try:
            return ValidationAssessment.from_dict(raw)
        except ValueError as exc:
            raise KnowledgeStorageError(str(exc)) from exc

    def save_contradiction(self, record: ContradictionRecord, *, overwrite: bool = False) -> Path:
        target = _contained_json_path(
            self._bucket("contradictions"), record.contradiction_id, label="contradiction_id"
        )
        return _write_json(target, record.to_dict(), overwrite=overwrite)

    def list_contradictions(self, knowledge_id: str | None = None) -> tuple[ContradictionRecord, ...]:
        items: list[ContradictionRecord] = []
        for cid in _list_ids(self._bucket("contradictions")):
            target = _contained_json_path(self._bucket("contradictions"), cid, label="contradiction_id")
            raw = _read_json(target, max_bytes=self._limits.max_json_bytes, label="ContradictionRecord")
            try:
                rec = ContradictionRecord.from_dict(raw)
            except ValueError as exc:
                raise KnowledgeStorageError(str(exc)) from exc
            if knowledge_id is None or rec.knowledge_id == knowledge_id:
                items.append(rec)
        return tuple(items)

    def save_review(self, decision: ValidationReviewDecision) -> Path:
        target = _contained_json_path(self._bucket("reviews"), decision.review_id, label="review_id")
        return _write_json(target, decision.to_dict(), overwrite=False)

    def list_reviews(self, knowledge_id: str | None = None) -> tuple[ValidationReviewDecision, ...]:
        items: list[ValidationReviewDecision] = []
        for rid in _list_ids(self._bucket("reviews")):
            target = _contained_json_path(self._bucket("reviews"), rid, label="review_id")
            raw = _read_json(target, max_bytes=self._limits.max_json_bytes, label="ValidationReviewDecision")
            try:
                rec = ValidationReviewDecision.from_dict(raw)
            except ValueError as exc:
                raise KnowledgeStorageError(str(exc)) from exc
            if knowledge_id is None or rec.knowledge_id == knowledge_id:
                items.append(rec)
        return tuple(items)
