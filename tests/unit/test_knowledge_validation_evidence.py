"""Unit and adversarial deduplication tests for M17.3 validation evidence recording."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from featureguard.knowledge import (
    KNOWLEDGE_SCHEMA_VERSION,
    ApplicabilityContext,
    DuplicateClassification,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeSanitizationError,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    ValidationEvidenceSourceKind,
    ValidationOutcome,
    ValidationOverlayStore,
    record_validation_observation,
    summarize_independent_observations,
)


def _sample_item(scope: MemoryScope = MemoryScope.PROJECT_LOCAL, project_id: str | None = "proj-alpha") -> KnowledgeItem:
    prov = KnowledgeProvenance(
        project_id=project_id,
        framework_tags=("fastapi",),
        sources=(
            KnowledgeSource("experience_record", "exp-1", "a" * 64, "2026-12-19T10:00:00+00:00"),
        ),
        origin_sha256="b" * 64,
    )
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": "ki-del-1",
        "scope": scope.value,
        "category": KnowledgeCategory.DEFECT_PATTERN.value,
        "title": "DELETE returns 204 without removing record",
        "summary": "Verify DELETE is followed by GET returning 404.",
        "pattern_tags": ["delete"],
        "framework_tags": ["fastapi"],
        "recommended_checks": ["GET 404 after DELETE 204."],
        "limitations": ["Advisory only."],
        "confidence": KnowledgeConfidence.LOW.value,
        "validation_status": KnowledgeValidationStatus.VALIDATED_DETERMINISTIC.value,
        "provenance": prov.to_dict(),
        "revision": 1,
        "supersedes_id": None,
        "relationships": [],
        "advisory_only": True,
    }
    return KnowledgeItem(
        knowledge_id="ki-del-1",
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        scope=scope,
        category=KnowledgeCategory.DEFECT_PATTERN,
        title="DELETE returns 204 without removing record",
        summary="Verify DELETE is followed by GET returning 404.",
        pattern_tags=("delete",),
        framework_tags=("fastapi",),
        recommended_checks=("GET 404 after DELETE 204.",),
        limitations=("Advisory only.",),
        confidence=KnowledgeConfidence.LOW,
        validation_status=KnowledgeValidationStatus.VALIDATED_DETERMINISTIC,
        provenance=prov,
        revision=1,
        supersedes_id=None,
        relationships=(),
        content_sha256=KnowledgeItem.compute_sha256(payload),
        advisory_only=True,
    )


class TestValidationEvidence(unittest.TestCase):
    def test_three_captures_of_one_run_count_as_one_independent_observation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pstore = ProjectMemoryStore(Path(tmp) / "proj")
            vstore = ValidationOverlayStore(pstore.base_dir)
            item = _sample_item()
            pstore.save_item(item)
            before_item = (pstore.base_dir / "knowledge" / "ki-del-1.json").read_bytes()
            ctx = ApplicabilityContext(framework="fastapi", api_behavior_tag="delete-204-get-404")

            # Capture 1: M2 observation
            r1 = record_validation_observation(
                item=item,
                store=vstore,
                project_id="proj-alpha",
                underlying_event_id="wf-100",
                source_kind=ValidationEvidenceSourceKind.M2_OBSERVATION,
                source_id="trace-1",
                source_sha256="1" * 64,
                outcome=ValidationOutcome.SUPPORTS,
                context=ctx,
                summary="Observed GET 200 after DELETE 204.",
                observed_at="2026-12-19T10:00:00+00:00",
            )
            self.assertEqual(r1.classification, DuplicateClassification.NEW_INDEPENDENT)
            self.assertTrue(r1.counts_as_independent)

            # Capture 2: Exact duplicate with DIFFERENT timestamp (must stay idempotent duplicate)
            r_dup = record_validation_observation(
                item=item,
                store=vstore,
                project_id="proj-alpha",
                underlying_event_id="wf-100",
                source_kind=ValidationEvidenceSourceKind.M2_OBSERVATION,
                source_id="trace-1",
                source_sha256="1" * 64,
                outcome=ValidationOutcome.SUPPORTS,
                context=ctx,
                summary="Observed GET 200 after DELETE 204.",
                observed_at="2026-12-19T12:00:00+00:00",
            )
            self.assertEqual(r_dup.classification, DuplicateClassification.EXACT_DUPLICATE)
            self.assertFalse(r_dup.counts_as_independent)

            # Capture 3: M4 result for SAME underlying run wf-100 -> REPEATED_OBSERVATION
            r2 = record_validation_observation(
                item=item,
                store=vstore,
                project_id="proj-alpha",
                underlying_event_id="wf-100",
                source_kind=ValidationEvidenceSourceKind.M4_RESULT,
                source_id="rep-1",
                source_sha256="2" * 64,
                outcome=ValidationOutcome.SUPPORTS,
                context=ctx,
                summary="M4 confirmed DELETE failure.",
            )
            self.assertEqual(r2.classification, DuplicateClassification.REPEATED_OBSERVATION)
            self.assertFalse(r2.counts_as_independent)

            # Capture 4: M11 diagnostic for SAME underlying run wf-100 -> REPEATED_OBSERVATION
            r3 = record_validation_observation(
                item=item,
                store=vstore,
                project_id="proj-alpha",
                underlying_event_id="wf-100",
                source_kind=ValidationEvidenceSourceKind.M11_DIAGNOSTIC,
                source_id="fc-1",
                source_sha256="3" * 64,
                outcome=ValidationOutcome.SUPPORTS,
                context=ctx,
                summary="M11 captured missing state mutation.",
            )
            self.assertEqual(r3.classification, DuplicateClassification.REPEATED_OBSERVATION)
            self.assertFalse(r3.counts_as_independent)

            # Summary MUST count 1 independent observation across 3 raw captures
            summary = summarize_independent_observations(vstore.list_observations(item.knowledge_id))
            self.assertEqual(summary.total_raw_observations, 3)
            self.assertEqual(summary.independent_supporting_count, 1)
            self.assertEqual(summary.distinct_project_count, 1)

            # Second genuinely independent run in another project increments count to 2
            r4 = record_validation_observation(
                item=item,
                store=vstore,
                project_id="proj-beta",
                underlying_event_id="wf-200",
                source_kind=ValidationEvidenceSourceKind.INDEPENDENT_PROJECT,
                source_id="rep-2",
                source_sha256="4" * 64,
                outcome=ValidationOutcome.SUPPORTS,
                context=ctx,
                summary="Second project confirmed DELETE defect.",
            )
            self.assertEqual(r4.classification, DuplicateClassification.NEW_INDEPENDENT)
            summary2 = summarize_independent_observations(vstore.list_observations(item.knowledge_id))
            self.assertEqual(summary2.independent_supporting_count, 2)
            self.assertEqual(summary2.distinct_project_count, 2)

            # Original M16 KnowledgeItem remains byte-for-byte unchanged
            self.assertEqual((pstore.base_dir / "knowledge" / "ki-del-1.json").read_bytes(), before_item)

    def test_missing_identifiers_and_shared_sanitization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vstore = ValidationOverlayStore(Path(tmp) / "shared")
            shared_item = _sample_item(scope=MemoryScope.SHARED_GLOBAL, project_id=None)
            ctx = ApplicabilityContext(framework="fastapi")

            # Missing underlying_event_id rejected conservatively
            with self.assertRaises(ValueError):
                record_validation_observation(
                    item=shared_item,
                    store=vstore,
                    project_id="proj-alpha",
                    underlying_event_id="   ",
                    source_kind=ValidationEvidenceSourceKind.M4_RESULT,
                    source_id="rep-1",
                    source_sha256="1" * 64,
                    outcome=ValidationOutcome.SUPPORTS,
                    context=ctx,
                    summary="Clean summary.",
                )

            # Private project_id or secret leaked into shared observation summary rejected
            with self.assertRaises(KnowledgeSanitizationError):
                record_validation_observation(
                    item=shared_item,
                    store=vstore,
                    project_id="proj-secret-alpha",
                    underlying_event_id="wf-1",
                    source_kind=ValidationEvidenceSourceKind.M4_RESULT,
                    source_id="rep-1",
                    source_sha256="1" * 64,
                    outcome=ValidationOutcome.SUPPORTS,
                    context=ctx,
                    summary="Failed in proj-secret-alpha with token=abc123",
                )


if __name__ == "__main__":
    unittest.main()
