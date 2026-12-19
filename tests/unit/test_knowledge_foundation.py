"""Unit and safety tests for FeatureGuard M16.2 Knowledge Engine foundation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from featureguard.knowledge import (
    KNOWLEDGE_SCHEMA_VERSION,
    ExperienceRecord,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeLimits,
    KnowledgeProvenance,
    KnowledgeRelationship,
    KnowledgeRelationshipKind,
    KnowledgeRevision,
    KnowledgeSource,
    KnowledgeStorageError,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    SharedKnowledgeStore,
    default_shared_knowledge_dir,
    deserialize_experience_record,
    deserialize_knowledge_item,
    serialize_experience_record,
    serialize_knowledge_item,
)
from featureguard.project import create_project, open_project


def _make_experience(project_id: str = "proj-alpha", exp_id: str = "exp-001") -> ExperienceRecord:
    base = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "experience_id": exp_id,
        "project_id": project_id,
        "spec_hashes": ["a" * 64],
        "candidate_config_fingerprint": "b" * 64,
        "pipeline_sha256": "c" * 64,
        "detected_frameworks": ["fastapi"],
        "route_count": 7,
        "symbol_count": 28,
        "observed_verdict_counts": {"fail": 2, "pass": 1},
        "gap_kinds": ["missing_state_mutation"],
        "defect_signatures": ["delete-no-mutation"],
        "successful_strategies": ["post-delete-get-404"],
        "previous_experience_id": None,
    }
    sha = ExperienceRecord.compute_sha256(base)
    return ExperienceRecord(
        experience_id=exp_id,
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        project_id=project_id,
        recorded_at="2026-12-19T10:00:00+00:00",
        spec_hashes=("a" * 64,),
        candidate_config_fingerprint="b" * 64,
        pipeline_sha256="c" * 64,
        detected_frameworks=("fastapi",),
        route_count=7,
        symbol_count=28,
        observed_verdict_counts={"fail": 2, "pass": 1},
        gap_kinds=("missing_state_mutation",),
        defect_signatures=("delete-no-mutation",),
        successful_strategies=("post-delete-get-404",),
        previous_experience_id=None,
        record_sha256=sha,
    )


def _make_item(
    *,
    knowledge_id: str = "ki-001",
    scope: MemoryScope = MemoryScope.PROJECT_LOCAL,
    project_id: str | None = "proj-alpha",
    status: KnowledgeValidationStatus = KnowledgeValidationStatus.VALIDATED_DETERMINISTIC,
) -> KnowledgeItem:
    prov = KnowledgeProvenance(
        project_id=project_id,
        framework_tags=("fastapi",),
        sources=(
            KnowledgeSource(
                source_kind="m11_failure_case",
                artifact_id="fc-001",
                artifact_sha256="d" * 64,
                recorded_at="2026-12-19T10:00:00+00:00",
            ),
        ),
        origin_sha256="e" * 64,
    )
    rel = KnowledgeRelationship(
        rel_kind=KnowledgeRelationshipKind.RELATES_TO,
        source_id=knowledge_id,
        target_id="ki-ref",
    )
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": knowledge_id,
        "scope": scope.value,
        "category": KnowledgeCategory.DEFECT_PATTERN.value,
        "title": "DELETE returns 204 without removing record",
        "summary": "Verify DELETE is followed by GET returning 404.",
        "pattern_tags": ["delete", "state_mutation"],
        "framework_tags": ["fastapi"],
        "recommended_checks": ["Follow DELETE 204 with GET expecting 404"],
        "limitations": ["Advisory hint only; verify at runtime via M4."],
        "confidence": KnowledgeConfidence.MEDIUM.value,
        "validation_status": status.value,
        "provenance": prov.to_dict(),
        "revision": 1,
        "supersedes_id": None,
        "relationships": [rel.to_dict()],
        "advisory_only": True,
    }
    sha = KnowledgeItem.compute_sha256(payload)
    return KnowledgeItem(
        knowledge_id=knowledge_id,
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        scope=scope,
        category=KnowledgeCategory.DEFECT_PATTERN,
        title="DELETE returns 204 without removing record",
        summary="Verify DELETE is followed by GET returning 404.",
        pattern_tags=("delete", "state_mutation"),
        framework_tags=("fastapi",),
        recommended_checks=("Follow DELETE 204 with GET expecting 404",),
        limitations=("Advisory hint only; verify at runtime via M4.",),
        confidence=KnowledgeConfidence.MEDIUM,
        validation_status=status,
        provenance=prov,
        revision=1,
        supersedes_id=None,
        relationships=(rel,),
        content_sha256=sha,
        advisory_only=True,
    )


class TestKnowledgeFoundation(unittest.TestCase):
    def test_limits_and_default_shared_dir_override(self) -> None:
        self.assertEqual(KnowledgeLimits().max_retrieval_results, 50)
        with self.assertRaises(ValueError):
            KnowledgeLimits(max_title_len=0)
        custom = default_shared_knowledge_dir({"FEATUREGUARD_KNOWLEDGE_DIR": "/tmp/fg_kb"})
        self.assertEqual(custom, Path("/tmp/fg_kb"))

    def test_model_invariants_and_tamper_detection(self) -> None:
        exp = _make_experience()
        raw_exp = serialize_experience_record(exp)
        self.assertEqual(deserialize_experience_record(raw_exp), exp)
        raw_exp["route_count"] = 99
        with self.assertRaises(ValueError):
            deserialize_experience_record(raw_exp)

        item = _make_item()
        raw_item = serialize_knowledge_item(item)
        self.assertEqual(deserialize_knowledge_item(raw_item), item)

        raw_item["title"] = "tampered title"
        with self.assertRaises(ValueError):
            deserialize_knowledge_item(raw_item)

        raw_non_adv = serialize_knowledge_item(item)
        raw_non_adv["advisory_only"] = False
        with self.assertRaises(ValueError):
            deserialize_knowledge_item(raw_non_adv)

        # SHARED_GLOBAL items must never retain project_id
        with self.assertRaises(ValueError):
            _make_item(scope=MemoryScope.SHARED_GLOBAL, project_id="proj-secret")

    def test_project_and_shared_store_isolation_and_revisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_a = Path(tmp) / "proj_a"
            root_b = Path(tmp) / "proj_b"
            shared_dir = Path(tmp) / "shared_kb"
            create_project(root_a, "ProjA")
            create_project(root_b, "ProjB")

            store_a = ProjectMemoryStore(root_a)
            store_b = ProjectMemoryStore(root_b)
            shared = SharedKnowledgeStore(shared_dir)

            exp = _make_experience(project_id="proj-a")
            local_item = _make_item(knowledge_id="ki-local-1", scope=MemoryScope.PROJECT_LOCAL, project_id="proj-a")
            shared_item = _make_item(
                knowledge_id="ki-shared-1",
                scope=MemoryScope.SHARED_GLOBAL,
                project_id=None,
                status=KnowledgeValidationStatus.HUMAN_APPROVED,
            )

            store_a.save_experience(exp)
            store_a.save_item(local_item)
            shared.save_item(shared_item)

            # Strict isolation between workspaces & scopes
            self.assertEqual(store_a.list_experiences(), ("exp-001",))
            self.assertEqual(store_b.list_experiences(), ())
            self.assertEqual(store_b.list_items(), ())
            self.assertEqual(shared.list_items(), ("ki-shared-1",))

            with self.assertRaises(KnowledgeStorageError):
                store_a.save_item(shared_item)
            with self.assertRaises(KnowledgeStorageError):
                shared.save_item(local_item)

            # Overwrite protection
            with self.assertRaises(KnowledgeStorageError):
                store_a.save_item(local_item, overwrite=False)

            # Revisions ordered deterministically
            rev1 = KnowledgeRevision(
                revision_id="rev-001",
                schema_version=KNOWLEDGE_SCHEMA_VERSION,
                knowledge_id="ki-local-1",
                revision=1,
                action="create",
                previous_status=None,
                new_status=KnowledgeValidationStatus.VALIDATED_DETERMINISTIC,
                reason="Initial deterministic capture",
                actor="system",
                recorded_at="2026-12-19T10:00:00+00:00",
            )
            rev2 = KnowledgeRevision(
                revision_id="rev-002",
                schema_version=KNOWLEDGE_SCHEMA_VERSION,
                knowledge_id="ki-local-1",
                revision=2,
                action="revoke",
                previous_status=KnowledgeValidationStatus.VALIDATED_DETERMINISTIC,
                new_status=KnowledgeValidationStatus.REVOKED,
                reason="Marked obsolete",
                actor="alice",
                recorded_at="2026-12-19T10:05:00+00:00",
            )
            store_a.save_revision(rev2)
            store_a.save_revision(rev1)
            loaded_revs = store_a.list_revisions("ki-local-1")
            self.assertEqual([r.revision for r in loaded_revs], [1, 2])

            # Existing project handle remains valid even without artifacts/memory/
            handle_b = open_project(root_b)
            self.assertEqual(handle_b.metadata.project_name, "ProjB")

    def test_traversal_corrupt_json_and_symlink_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ProjectMemoryStore(Path(tmp) / "proj")
            with self.assertRaises(KnowledgeStorageError):
                store.load_item("../escape")
            with self.assertRaises(KnowledgeStorageError):
                store.load_experience("bad/path")

            bad_dir = store.base_dir / "knowledge"
            bad_dir.mkdir(parents=True, exist_ok=True)
            (bad_dir / "corrupt.json").write_text("{not-json", encoding="utf-8")
            with self.assertRaises(KnowledgeStorageError):
                store.load_item("corrupt")

            wrong_ver = bad_dir / "wrong_ver.json"
            wrong_ver.write_text(json.dumps({"schema_version": "9.9"}), encoding="utf-8")
            with self.assertRaises(KnowledgeStorageError):
                store.load_item("wrong_ver")

            outside = Path(tmp) / "outside.json"
            outside.write_text("{}", encoding="utf-8")
            link = bad_dir / "sym.json"
            try:
                os.symlink(outside, link)
            except OSError:
                self.skipTest("Symlink creation requires elevated privileges on this host.")
            self.assertNotIn("sym", store.list_items())
            with self.assertRaises(KnowledgeStorageError):
                store.load_item("sym")


if __name__ == "__main__":
    unittest.main()
