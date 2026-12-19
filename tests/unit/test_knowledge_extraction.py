"""Unit and security tests for FeatureGuard M16.3 capture, sanitizer, and extraction."""

from __future__ import annotations

from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from featureguard.knowledge import (
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgePromotionError,
    KnowledgeRelationshipKind,
    KnowledgeSanitizationError,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    PromotionApproval,
    SharedKnowledgeStore,
    capture_experience,
    extract_knowledge_items,
    promote_to_shared,
    revoke_knowledge_item,
    validate_knowledge_item_for_sharing,
    validate_payload_for_sharing,
    validate_shared_text,
)


def _mock_inputs() -> dict[str, object]:
    run_record = SimpleNamespace(
        spec_hashes=("a" * 64,),
        candidate_config_fingerprint="b" * 64,
        verification_report=SimpleNamespace(
            requirement_results=(
                SimpleNamespace(verdict=SimpleNamespace(value="pass")),
                SimpleNamespace(verdict=SimpleNamespace(value="fail")),
            )
        ),
    )
    failure_case = SimpleNamespace(
        spec_hashes=("a" * 64,),
        candidate_config_fingerprint="b" * 64,
        failed_requirement_ids=("REQ-003",),
    )
    loc_report = SimpleNamespace(
        assessments=(
            SimpleNamespace(
                gaps=(
                    SimpleNamespace(kind=SimpleNamespace(value="missing_state_mutation")),
                    SimpleNamespace(kind=SimpleNamespace(value="missing_validation")),
                )
            ),
        )
    )
    deep_analysis = SimpleNamespace(
        pipeline_sha256="c" * 64,
        truncated=True,
        is_complete=False,
        codebase_index=SimpleNamespace(
            routes=(SimpleNamespace(framework=SimpleNamespace(value="fastapi")),),
            symbols=(SimpleNamespace(qualified_name="create_app.<locals>.delete_student"),),
        ),
    )
    return {
        "run_record": run_record,
        "failure_case": failure_case,
        "localization_report": loc_report,
        "deep_analysis": deep_analysis,
    }


class TestKnowledgeExtractionAndSanitizer(unittest.TestCase):
    def test_capture_and_extraction_are_deterministic_and_low_confidence(self) -> None:
        inputs = _mock_inputs()
        exp1 = capture_experience(project_id="proj-alpha", recorded_at="2026-12-19T10:00:00+00:00", **inputs)
        exp2 = capture_experience(project_id="proj-alpha", recorded_at="2026-12-19T10:05:00+00:00", **inputs)

        # Duplicate capture produces identical stable ID and fingerprint
        self.assertEqual(exp1.experience_id, exp2.experience_id)
        self.assertEqual(exp1.record_sha256, exp2.record_sha256)
        self.assertIn("fastapi", exp1.detected_frameworks)
        self.assertIn("missing-state-mutation", exp1.defect_signatures)
        self.assertIn("missing-validation-rejection", exp1.defect_signatures)
        self.assertIn("post-delete-get-404", exp1.successful_strategies)
        self.assertIn("use-m10-deep-for-factory-routes", exp1.successful_strategies)

        items = extract_knowledge_items(exp1)
        categories = {i.category for i in items}
        self.assertIn(KnowledgeCategory.FRAMEWORK_PATTERN, categories)
        self.assertIn(KnowledgeCategory.DEFECT_PATTERN, categories)
        self.assertIn(KnowledgeCategory.STATIC_ANALYSIS_LIMITATION, categories)
        self.assertIn(KnowledgeCategory.VERIFICATION_STRATEGY, categories)
        self.assertIn(KnowledgeCategory.API_RELATIONSHIP, categories)

        # Every extracted item is PROJECT_LOCAL, LOW confidence, advisory, and provenance-linked
        for item in items:
            self.assertEqual(item.scope, MemoryScope.PROJECT_LOCAL)
            self.assertEqual(item.confidence, KnowledgeConfidence.LOW)
            self.assertEqual(item.validation_status, KnowledgeValidationStatus.VALIDATED_DETERMINISTIC)
            self.assertTrue(item.advisory_only)
            self.assertEqual(item.provenance.sources[0].artifact_id, exp1.experience_id)
            self.assertEqual(item.provenance.sources[0].artifact_sha256, exp1.record_sha256)
            self.assertTrue(
                any(r.rel_kind == KnowledgeRelationshipKind.DERIVED_FROM for r in item.relationships)
            )

    def test_sanitizer_rejects_sensitive_and_unsafe_content(self) -> None:
        unsafe_samples = [
            "Authorization header Bearer abcdef123456",
            "Use token=supersecretvalue123",
            "Key sk-1234567890abcdefghij",
            "Read env:FG_ADMIN_TOKEN before run",
            "Target http://127.0.0.1:8000/orders",
            "Internal address 10.0.0.42 failed",
            "Contact admin@private-company.internal",
            r"Loaded C:\Users\alice\secret\app.py",
            "Loaded /home/alice/private/main.py",
            "def delete_student(id): return True",
            "import os",
            "```python\nx = 1\n```",
            "Traceback (most recent call last): error",
            "line1\nline2",
        ]
        for sample in unsafe_samples:
            with self.subTest(sample=sample):
                with self.assertRaises(KnowledgeSanitizationError):
                    validate_shared_text(sample)

        # Forbidden project identifier rejected
        with self.assertRaises(KnowledgeSanitizationError):
            validate_shared_text("Observed defect in AcmeOrdersAPI", forbidden_terms=("AcmeOrdersAPI",))

        # Nested JSON payload inspection catches buried secrets
        nested = {"outer": [{"meta": {"note": "token=hiddenvalue123"}}]}
        with self.assertRaises(KnowledgeSanitizationError):
            validate_payload_for_sharing(nested)

        # Clean abstracted engineering pattern passes unchanged
        clean = "Verify DELETE 204 with a follow-up GET expecting 404."
        self.assertEqual(validate_shared_text(clean), clean)

    def test_human_gated_promotion_and_revocation_preserve_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj_store = ProjectMemoryStore(Path(tmp) / "proj")
            shared_store = SharedKnowledgeStore(Path(tmp) / "shared")

            exp = capture_experience(project_id="proj-private-xyz", **_mock_inputs())
            proj_store.save_experience(exp)
            items = extract_knowledge_items(exp)
            target_item = next(i for i in items if "DELETE" in i.title)
            proj_store.save_item(target_item)

            # Denied approval fails closed
            denied = PromotionApproval(
                knowledge_id=target_item.knowledge_id,
                content_sha256=target_item.content_sha256,
                approved_by="reviewer",
                approved=False,
                reason="Not reviewed yet",
            )
            with self.assertRaises(KnowledgePromotionError):
                promote_to_shared(target_item, approval=denied, shared_store=shared_store)

            # Mismatched fingerprint fails closed
            stale = PromotionApproval(
                knowledge_id=target_item.knowledge_id,
                content_sha256="0" * 64,
                approved_by="reviewer",
                approved=True,
                reason="Stale approval",
            )
            with self.assertRaises(KnowledgePromotionError):
                promote_to_shared(target_item, approval=stale, shared_store=shared_store)

            # Approved promotion succeeds, strips project_id, leaves local intact
            approved = PromotionApproval(
                knowledge_id=target_item.knowledge_id,
                content_sha256=target_item.content_sha256,
                approved_by="alice",
                approved=True,
                reason="Verified reusable REST defect pattern",
            )
            shared_item = promote_to_shared(
                target_item,
                approval=approved,
                shared_store=shared_store,
                forbidden_project_terms=("proj-private-xyz", "StudentManagement"),
            )
            self.assertEqual(shared_item.scope, MemoryScope.SHARED_GLOBAL)
            self.assertIsNone(shared_item.provenance.project_id)
            self.assertEqual(shared_item.validation_status, KnowledgeValidationStatus.HUMAN_APPROVED)
            self.assertEqual(proj_store.load_item(target_item.knowledge_id), target_item)

            # Revoking preserves revision history
            revoked = revoke_knowledge_item(
                shared_item,
                store=shared_store,
                actor="alice",
                reason="Superseded by newer guidance",
            )
            self.assertEqual(revoked.validation_status, KnowledgeValidationStatus.REVOKED)
            self.assertEqual(revoked.revision, 2)
            revs = shared_store.list_revisions(shared_item.knowledge_id)
            self.assertEqual([r.action for r in revs], ["promote", "revoke"])

            # Sanitizer blocks forbidden term directly on item
            with self.assertRaises(KnowledgeSanitizationError):
                validate_knowledge_item_for_sharing(
                    target_item,
                    forbidden_project_terms=("DELETE",),
                )


if __name__ == "__main__":
    unittest.main()
