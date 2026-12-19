"""Unit and adversarial isolation tests for FeatureGuard M16.4 retrieval & ranking."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from featureguard.knowledge import (
    KNOWLEDGE_SCHEMA_VERSION,
    RETRIEVED_KNOWLEDGE_LABEL,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeRelationship,
    KnowledgeRelationshipKind,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    RetrievalQuery,
    SharedKnowledgeStore,
    retrieve_knowledge,
    retrieve_project_memory,
    retrieve_shared_knowledge,
)


def _item(
    kid: str,
    *,
    scope: MemoryScope = MemoryScope.PROJECT_LOCAL,
    project_id: str | None = "proj-a",
    category: KnowledgeCategory = KnowledgeCategory.DEFECT_PATTERN,
    title: str = "DELETE returns 204 without removing record",
    summary: str = "Follow DELETE 204 with GET expecting 404.",
    pattern_tags: tuple[str, ...] = ("delete", "state_mutation"),
    framework_tags: tuple[str, ...] = ("fastapi",),
    checks: tuple[str, ...] = ("Check GET returns 404 after DELETE 204.",),
    confidence: KnowledgeConfidence = KnowledgeConfidence.LOW,
    status: KnowledgeValidationStatus = KnowledgeValidationStatus.VALIDATED_DETERMINISTIC,
    supersedes_id: str | None = None,
    related_to: str | None = None,
) -> KnowledgeItem:
    prov = KnowledgeProvenance(
        project_id=project_id,
        framework_tags=framework_tags,
        sources=(
            KnowledgeSource(
                source_kind="experience_record",
                artifact_id="exp-1",
                artifact_sha256="a" * 64,
                recorded_at="2026-12-19T10:00:00+00:00",
            ),
        ),
        origin_sha256="b" * 64,
    )
    rels = (
        (
            KnowledgeRelationship(
                rel_kind=KnowledgeRelationshipKind.RELATES_TO,
                source_id=kid,
                target_id=related_to,
            ),
        )
        if related_to
        else ()
    )
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": kid,
        "scope": scope.value,
        "category": category.value,
        "title": title,
        "summary": summary,
        "pattern_tags": list(pattern_tags),
        "framework_tags": list(framework_tags),
        "recommended_checks": list(checks),
        "limitations": ["Advisory only."],
        "confidence": confidence.value,
        "validation_status": status.value,
        "provenance": prov.to_dict(),
        "revision": 1,
        "supersedes_id": supersedes_id,
        "relationships": [r.to_dict() for r in rels],
        "advisory_only": True,
    }
    return KnowledgeItem(
        knowledge_id=kid,
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        scope=scope,
        category=category,
        title=title,
        summary=summary,
        pattern_tags=pattern_tags,
        framework_tags=framework_tags,
        recommended_checks=checks,
        limitations=("Advisory only.",),
        confidence=confidence,
        validation_status=status,
        provenance=prov,
        revision=1,
        supersedes_id=supersedes_id,
        relationships=rels,
        content_sha256=KnowledgeItem.compute_sha256(payload),
        advisory_only=True,
    )


class TestKnowledgeRetriever(unittest.TestCase):
    def test_project_and_shared_isolation_and_eligibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj_a = ProjectMemoryStore(Path(tmp) / "proj_a")
            shared = SharedKnowledgeStore(Path(tmp) / "shared")

            own = _item("ki-own", project_id="proj-a", related_to="ki-ref-1")
            foreign = _item("ki-foreign", project_id="proj-b")
            revoked = _item("ki-revoked", project_id="proj-a", status=KnowledgeValidationStatus.REVOKED)
            deprecated = _item("ki-depr", project_id="proj-a", status=KnowledgeValidationStatus.DEPRECATED)
            old_item = _item("ki-old", project_id="proj-a")
            new_item = _item("ki-new", project_id="proj-a", supersedes_id="ki-old")
            for x in (own, foreign, revoked, deprecated, old_item, new_item):
                proj_a.save_item(x)

            # Corrupt file in project store must be skipped cleanly
            (proj_a.base_dir / "knowledge" / "corrupt.json").write_text("{bad", encoding="utf-8")

            res = retrieve_project_memory(
                proj_a,
                RetrievalQuery(text="DELETE", include_related=True),
                expected_project_id="proj-a",
            )
            ids = [h.item.knowledge_id for h in res.project_local]
            self.assertEqual(ids, ["ki-new", "ki-own"])
            self.assertEqual(res.shared, ())
            self.assertEqual(res.skipped_corrupt_count, 1)
            self.assertTrue(all(h.label == RETRIEVED_KNOWLEDGE_LABEL for h in res.project_local))
            own_hit = next(h for h in res.project_local if h.item.knowledge_id == "ki-own")
            self.assertEqual(own_hit.related_ids, ("ki-ref-1",))

            # Shared store: only HUMAN_APPROVED and non-superseded returned
            sh_ok = _item(
                "sh-ok",
                scope=MemoryScope.SHARED_GLOBAL,
                project_id=None,
                status=KnowledgeValidationStatus.HUMAN_APPROVED,
            )
            sh_unrev = _item(
                "sh-unrev",
                scope=MemoryScope.SHARED_GLOBAL,
                project_id=None,
                status=KnowledgeValidationStatus.CANDIDATE_UNREVIEWED,
            )
            sh_rev = _item(
                "sh-rev",
                scope=MemoryScope.SHARED_GLOBAL,
                project_id=None,
                status=KnowledgeValidationStatus.REVOKED,
            )
            for x in (sh_ok, sh_unrev, sh_rev):
                shared.save_item(x)

            sres = retrieve_shared_knowledge(shared, RetrievalQuery(text="DELETE"))
            self.assertEqual([h.item.knowledge_id for h in sres.shared], ["sh-ok"])
            self.assertIsNone(sres.shared[0].item.provenance.project_id)

            # Combined retrieval keeps both scopes strictly separate
            both = retrieve_knowledge(
                RetrievalQuery(text="DELETE"),
                project_store=proj_a,
                expected_project_id="proj-a",
                shared_store=shared,
            )
            self.assertEqual({h.item.scope for h in both.project_local}, {MemoryScope.PROJECT_LOCAL})
            self.assertEqual({h.item.scope for h in both.shared}, {MemoryScope.SHARED_GLOBAL})

    def test_ranking_determinism_filters_and_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ProjectMemoryStore(Path(tmp) / "proj")
            exact = _item(
                "ki-b-exact",
                title="Missing state mutation in DELETE handler",
                summary="No state removal observed.",
                confidence=KnowledgeConfidence.LOW,
            )
            irrelevant_high = _item(
                "ki-a-irrel",
                title="OAuth token refresh rotation",
                summary="Use short-lived access tokens.",
                pattern_tags=("oauth", "jwt"),
                confidence=KnowledgeConfidence.HIGH,
                status=KnowledgeValidationStatus.HUMAN_APPROVED,
            )
            tie_1 = _item("ki-c-tie", title="DELETE state check", pattern_tags=("delete",), confidence=KnowledgeConfidence.MEDIUM)
            tie_2 = _item("ki-d-tie", title="DELETE state check", pattern_tags=("delete",), confidence=KnowledgeConfidence.MEDIUM)
            for x in (exact, irrelevant_high, tie_1, tie_2):
                store.save_item(x)

            before_bytes = (store.base_dir / "knowledge" / "ki-b-exact.json").read_bytes()

            # High confidence irrelevant item MUST NOT match text query
            res = retrieve_project_memory(
                store,
                RetrievalQuery(
                    text="missing state mutation",
                    framework_tags=("fastapi",),
                    categories=(KnowledgeCategory.DEFECT_PATTERN,),
                ),
            )
            self.assertEqual(
                [h.item.knowledge_id for h in res.project_local],
                ["ki-b-exact", "ki-c-tie", "ki-d-tie"],
            )
            self.assertNotIn("ki-a-irrel", [h.item.knowledge_id for h in res.project_local])
            self.assertIn("exact_phrase:title", res.project_local[0].reasons)

            # Deterministic tie-breaking by knowledge_id & limit truncation
            tie_res = retrieve_project_memory(store, RetrievalQuery(text="DELETE state check", limit=1))
            self.assertEqual([h.item.knowledge_id for h in tie_res.project_local], ["ki-c-tie"])
            self.assertTrue(tie_res.truncated)

            # Retrieval never mutates stored files
            after_bytes = (store.base_dir / "knowledge" / "ki-b-exact.json").read_bytes()
            self.assertEqual(before_bytes, after_bytes)

            # Invalid query parameters fail loudly
            with self.assertRaises(ValueError):
                RetrievalQuery(limit=0)
            with self.assertRaises(ValueError):
                RetrievalQuery(framework_tags=("",))


if __name__ == "__main__":
    unittest.main()
