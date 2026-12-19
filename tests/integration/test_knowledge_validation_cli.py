"""Integration tests for FeatureGuard M17.7 KnowledgeValidationService & CLI."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from featureguard.cli.main import main as cli_main
from featureguard.knowledge import (
    KNOWLEDGE_SCHEMA_VERSION,
    ApplicabilityContext,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    ValidationEvidenceSourceKind,
    ValidationOutcome,
    ValidationOverlayStore,
    record_validation_observation,
)
from featureguard.project import create_project


def _seed(proj: Path, project_id: str) -> KnowledgeItem:
    pstore = ProjectMemoryStore(proj)
    vstore = ValidationOverlayStore(pstore.base_dir)
    prov = KnowledgeProvenance(
        project_id=project_id,
        framework_tags=("fastapi",),
        sources=(KnowledgeSource("exp", "e1", "a" * 64, "2026-12-19T10:00:00+00:00"),),
        origin_sha256="b" * 64,
    )
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": "ki-val-1",
        "scope": MemoryScope.PROJECT_LOCAL.value,
        "category": KnowledgeCategory.DEFECT_PATTERN.value,
        "title": "DELETE defect",
        "summary": "DELETE 204 followed by GET 404.",
        "pattern_tags": ["delete"],
        "framework_tags": ["fastapi"],
        "recommended_checks": ["GET 404"],
        "limitations": ["Advisory"],
        "confidence": KnowledgeConfidence.LOW.value,
        "validation_status": KnowledgeValidationStatus.VALIDATED_DETERMINISTIC.value,
        "provenance": prov.to_dict(),
        "revision": 1,
        "supersedes_id": None,
        "relationships": [],
        "advisory_only": True,
    }
    item = KnowledgeItem(
        knowledge_id="ki-val-1",
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        scope=MemoryScope.PROJECT_LOCAL,
        category=KnowledgeCategory.DEFECT_PATTERN,
        title="DELETE defect",
        summary="DELETE 204 followed by GET 404.",
        pattern_tags=("delete",),
        framework_tags=("fastapi",),
        recommended_checks=("GET 404",),
        limitations=("Advisory",),
        confidence=KnowledgeConfidence.LOW,
        validation_status=KnowledgeValidationStatus.VALIDATED_DETERMINISTIC,
        provenance=prov,
        revision=1,
        supersedes_id=None,
        relationships=(),
        content_sha256=KnowledgeItem.compute_sha256(payload),
        advisory_only=True,
    )
    pstore.save_item(item)
    ctx = ApplicabilityContext(
        framework="fastapi",
        framework_version_range=">=0.100,<1.0",
        python_minor="3.14",
        api_behavior_tag="delete-204-get-404",
        config_tags=("pydantic-v2",),
    )
    record_validation_observation(
        item=item,
        store=vstore,
        project_id=project_id,
        underlying_event_id="wf-1",
        source_kind=ValidationEvidenceSourceKind.M4_RESULT,
        source_id="rep-1",
        source_sha256="1" * 64,
        outcome=ValidationOutcome.SUPPORTS,
        context=ctx,
        summary="Confirmed defect.",
        observed_at="2026-12-19T10:00:00+00:00",
    )
    record_validation_observation(
        item=item,
        store=vstore,
        project_id="proj-other",
        underlying_event_id="wf-2",
        source_kind=ValidationEvidenceSourceKind.INDEPENDENT_PROJECT,
        source_id="rep-2",
        source_sha256="2" * 64,
        outcome=ValidationOutcome.CONTRADICTS,
        context=ctx,
        summary="Conflicting observation.",
        observed_at="2026-12-19T11:00:00+00:00",
    )
    return item


def _cli(args: list[str], *, shared_dir: Path) -> tuple[int, str, str]:
    old = os.environ.get("FEATUREGUARD_KNOWLEDGE_DIR")
    os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = str(shared_dir)
    out, err = io.StringIO(), io.StringIO()
    try:
        code = cli_main(args, stdout=out, stderr=err)
    finally:
        if old is None:
            os.environ.pop("FEATUREGUARD_KNOWLEDGE_DIR", None)
        else:
            os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = old
    return code, out.getvalue(), err.getvalue()


class TestKnowledgeValidationCLI(unittest.TestCase):
    def test_full_validate_cli_workflow_and_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            shared = Path(tmp) / "shared"
            handle = create_project(proj, "ValDemo")
            item = _seed(proj, handle.metadata.project_id)
            before_item = (proj / "artifacts" / "memory" / "knowledge" / "ki-val-1.json").read_bytes()

            # observations
            c, out, err = _cli(["--json", "--project-path", str(proj), "knowledge", "validate", "observations", "ki-val-1"], shared_dir=shared)
            self.assertEqual(c, 0, err)
            self.assertEqual(len(json.loads(out)["observations"]), 2)

            # contradictions
            c, out, err = _cli(["--json", "--project-path", str(proj), "knowledge", "validate", "contradictions", "ki-val-1"], shared_dir=shared)
            self.assertEqual(c, 0, err)
            ctrs = json.loads(out)["contradictions"]
            self.assertEqual(len(ctrs), 1)
            ctr_id = ctrs[0]["contradiction_id"]

            # assess + show (disputed -> LOW)
            c, out, err = _cli(["--json", "--project-path", str(proj), "knowledge", "validate", "assess", "ki-val-1"], shared_dir=shared)
            self.assertEqual(c, 0, err)
            self.assertEqual(json.loads(out)["reliability_state"], "disputed")
            c, out, err = _cli(["--json", "--project-path", str(proj), "knowledge", "validate", "show", "ki-val-1"], shared_dir=shared)
            self.assertEqual(c, 0, err)
            self.assertEqual(json.loads(out)["confidence_breakdown"]["calibrated_confidence"], "low")

            # resolve requires --confirm
            c_nc, _, _ = _cli(
                ["--json", "--project-path", str(proj), "knowledge", "validate", "resolve", ctr_id, "--knowledge-id", "ki-val-1", "--reviewer", "alice", "--reason", "Reviewed"],
                shared_dir=shared,
            )
            self.assertEqual(c_nc, 2)

            # resolve & reopen succeed with --confirm
            c, out, err = _cli(
                ["--json", "--project-path", str(proj), "knowledge", "validate", "resolve", ctr_id, "--knowledge-id", "ki-val-1", "--reviewer", "alice", "--reason", "Resolved", "--confirm"],
                shared_dir=shared,
            )
            self.assertEqual(c, 0, err)
            self.assertTrue(json.loads(out)["resolved"])

            c, out, err = _cli(
                ["--json", "--project-path", str(proj), "knowledge", "validate", "reopen", ctr_id, "--knowledge-id", "ki-val-1", "--reviewer", "bob", "--reason", "Reopened", "--confirm"],
                shared_dir=shared,
            )
            self.assertEqual(c, 0, err)
            self.assertFalse(json.loads(out)["resolved"])

            # freshness (major bump -> incompatible + stale)
            c, out, err = _cli(
                ["--json", "--project-path", str(proj), "knowledge", "validate", "freshness", "ki-val-1", "--framework", "fastapi", "--framework-version", "1.2.0"],
                shared_dir=shared,
            )
            self.assertEqual(c, 0, err)
            self.assertEqual(json.loads(out)["applicability_status"], "incompatible")

            # review requires --confirm; request_revalidation preserves state
            c_rnc, _, _ = _cli(
                ["--json", "--project-path", str(proj), "knowledge", "validate", "review", "ki-val-1", "--action", "request_revalidation", "--reviewer", "alice", "--reason", "Recheck"],
                shared_dir=shared,
            )
            self.assertEqual(c_rnc, 2)

            c, out, err = _cli(
                ["--json", "--project-path", str(proj), "knowledge", "validate", "review", "ki-val-1", "--action", "request_revalidation", "--reviewer", "alice", "--reason", "Recheck", "--sha256", item.content_sha256, "--confirm"],
                shared_dir=shared,
            )
            self.assertEqual(c, 0, err)
            dec = json.loads(out)
            self.assertEqual(dec["previous_state"], dec["new_state"])

            # Stale SHA-256 rejected
            c_st, _, _ = _cli(
                ["--json", "--project-path", str(proj), "knowledge", "validate", "review", "ki-val-1", "--action", "validate", "--reviewer", "alice", "--reason", "Stale", "--sha256", "0" * 64, "--confirm"],
                shared_dir=shared,
            )
            self.assertNotEqual(c_st, 0)

            # history records resolve + reopen + request_revalidation
            c, out, err = _cli(["--json", "--project-path", str(proj), "knowledge", "validate", "history", "ki-val-1"], shared_dir=shared)
            self.assertEqual(c, 0, err)
            self.assertEqual(len(json.loads(out)["reviews"]), 3)

            # Original M16 KnowledgeItem remains byte-for-byte unchanged
            self.assertEqual(
                (proj / "artifacts" / "memory" / "knowledge" / "ki-val-1.json").read_bytes(),
                before_item,
            )


if __name__ == "__main__":
    unittest.main()
