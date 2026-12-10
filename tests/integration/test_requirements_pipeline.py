"""End-to-end offline integration tests for the M3 Requirement Intelligence pipeline."""

from dataclasses import replace
import json
import unittest

from featureguard.llm import LLMRequest, LLMResponse
from featureguard.requirements import (
    ClarificationInput,
    GroundingValidationError,
    ProvenanceKind,
    RequirementStatus,
    analyze_requirements,
    apply_clarifications,
    compute_text_hashes,
    validate_spec,
)


class _ScriptedFakeProvider:
    """Deterministic fake LLMProvider for multi-section end-to-end testing."""

    def __init__(self, payloads: list[dict[str, object]]) -> None:
        self._payloads = [json.dumps(item) for item in payloads]
        self.requests: list[LLMRequest] = []

    def generate(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        if not self._payloads:
            raise AssertionError("Unexpected extra LLM call.")
        return LLMResponse(
            raw_text=self._payloads.pop(0),
            provider="fake",
            model="fake-local",
            latency_ms=2.0,
        )


class TestM3RequirementIntelligencePipeline(unittest.TestCase):
    """End-to-end verification from raw Markdown spec through clarification."""

    def test_full_pipeline_extraction_validation_and_clarification_lifecycle(self) -> None:
        original_doc = (
            "# Authentication\r\n"
            "User must be authenticated.\r\n"
            "A user can log out and receives HTTP 200.\r\n"
            "\r\n"
            "# Orders\r\n"
            "User must be authenticated.\r\n"
            "A customer can cancel an order.\r\n"
            "\r\n"
            "# Retention\r\n"
            "Orders are deleted immediately and orders are retained for 30 days.\r\n"
        )
        _, orig_hash, norm_hash = compute_text_hashes(original_doc)

        auth_payload = {
            "requirements": [
                {
                    "title": "User logout",
                    "excerpt": "A user can log out and receives HTTP 200.",
                    "actor": {"text": "user", "provenance": "explicit"},
                    "preconditions": [
                        {
                            "text": "User must be authenticated.",
                            "provenance": "explicit",
                            "excerpt": "User must be authenticated.",
                        }
                    ],
                    "action": {"text": "log out", "provenance": "explicit"},
                    "expected_outcomes": [
                        {"text": "receives HTTP 200", "provenance": "explicit"}
                    ],
                    "constraints": [],
                    "invariants": [],
                    "status": "clear",
                    "ambiguities": [],
                }
            ],
            "global_invariants": [],
        }

        orders_payload = {
            "requirements": [
                {
                    "title": "Cancel order",
                    "excerpt": "A customer can cancel an order.",
                    "actor": {"text": "customer", "provenance": "explicit"},
                    "preconditions": [
                        {
                            "text": "User must be authenticated.",
                            "provenance": "explicit",
                            "excerpt": "User must be authenticated.",
                        },
                        {
                            "text": "Order is not yet shipped",
                            "provenance": "inferred",
                        },
                    ],
                    "action": {"text": "cancel an order", "provenance": "explicit"},
                    "expected_outcomes": [
                        {
                            "text": "Inventory is restored",
                            "provenance": "inferred",
                            "excerpt": "cancel an order",
                        }
                    ],
                    "constraints": [],
                    "invariants": [],
                    "status": "needs_clarification",
                    "ambiguities": [
                        {
                            "code": "MISSING_OUTCOME",
                            "message": "No explicit cancellation outcome specified.",
                            "question_for_user": "What happens when an order is cancelled?",
                        }
                    ],
                }
            ],
            "global_invariants": [],
        }

        retention_payload = {
            "requirements": [
                {
                    "title": "Order retention policy",
                    "excerpt": "Orders are deleted immediately and orders are retained for 30 days.",
                    "actor": None,
                    "preconditions": [],
                    "action": {
                        "text": "Orders are deleted immediately",
                        "provenance": "explicit",
                    },
                    "expected_outcomes": [
                        {"text": "deleted vs retained", "provenance": "conflicting"}
                    ],
                    "constraints": [],
                    "invariants": [],
                    "status": "conflicting",
                    "ambiguities": [
                        {
                            "code": "CONFLICT",
                            "message": "Contradictory retention rules.",
                            "question_for_user": "Are orders deleted immediately or retained for 30 days?",
                        }
                    ],
                }
            ],
            "global_invariants": [],
        }

        provider = _ScriptedFakeProvider([auth_payload, orders_payload, retention_payload])
        spec = analyze_requirements(original_doc, provider)

        self.assertEqual(len(provider.requests), 3)
        self.assertEqual(spec.original_text_sha256, orig_hash)
        self.assertEqual(spec.normalized_text_sha256, norm_hash)
        self.assertEqual(
            [r.requirement_id for r in spec.requirements],
            ["REQ-001", "REQ-002", "REQ-003"],
        )
        self.assertIs(spec.requirements[0].status, RequirementStatus.CLEAR)
        self.assertIs(spec.requirements[1].status, RequirementStatus.NEEDS_CLARIFICATION)
        self.assertIs(spec.requirements[2].status, RequirementStatus.CONFLICTING)

        # Repeated phrase in different sections has distinct grounded SourceSpans
        self.assertNotEqual(
            spec.requirements[0].preconditions[0].source_span,
            spec.requirements[1].preconditions[0].source_span,
        )
        # Inferred outcome with matching excerpt was NOT promoted to EXPLICIT
        self.assertIs(
            spec.requirements[1].expected_outcomes[0].provenance,
            ProvenanceKind.INFERRED,
        )
        validate_spec(spec, original_doc)

        # Scenario A: Apply resolved clarification to REQ-002
        resolved_spec = apply_clarifications(
            spec,
            [
                ClarificationInput(
                    clarification_id="CLR-001",
                    requirement_id="REQ-002",
                    question="What happens when an order is cancelled?",
                    answer="Order status is set to cancelled and HTTP 200 is returned.",
                    target_field="expected_outcomes",
                    resolved=True,
                )
            ],
            original_text=original_doc,
        )
        self.assertEqual(resolved_spec.original_text_sha256, orig_hash)
        self.assertEqual(resolved_spec.normalized_text_sha256, norm_hash)
        self.assertEqual(
            resolved_spec.requirements[1].source_span,
            spec.requirements[1].source_span,
        )
        self.assertIs(resolved_spec.requirements[1].status, RequirementStatus.CLEAR)
        # Unrelated inferred precondition and inferred outcome remain INFERRED
        self.assertIs(
            resolved_spec.requirements[1].preconditions[1].provenance,
            ProvenanceKind.INFERRED,
        )
        self.assertIs(
            resolved_spec.requirements[1].expected_outcomes[0].provenance,
            ProvenanceKind.INFERRED,
        )
        self.assertIs(
            resolved_spec.requirements[1].expected_outcomes[1].provenance,
            ProvenanceKind.CLARIFIED,
        )
        # Conflicting REQ-003 remains CONFLICTING
        self.assertIs(resolved_spec.requirements[2].status, RequirementStatus.CONFLICTING)
        self.assertEqual(len(resolved_spec.clarifications_applied), 1)
        validate_spec(resolved_spec, original_doc)

        # Scenario B: Apply unresolved clarification to REQ-002
        unresolved_spec = apply_clarifications(
            spec,
            [
                ClarificationInput(
                    clarification_id="CLR-002",
                    requirement_id="REQ-002",
                    question="What happens when an order is cancelled?",
                    answer="Pending product-owner confirmation.",
                    target_field="expected_outcomes",
                    resolved=False,
                )
            ],
            original_text=original_doc,
        )
        self.assertIs(unresolved_spec.requirements[1].status, RequirementStatus.NEEDS_CLARIFICATION)
        self.assertEqual(len(unresolved_spec.requirements[1].ambiguities), 1)
        self.assertEqual(len(unresolved_spec.clarifications_applied), 1)
        validate_spec(unresolved_spec, original_doc)

        # Invalid specification cannot pass validate_spec
        tampered = replace(resolved_spec, original_text_sha256="0" * 64)
        with self.assertRaises(GroundingValidationError):
            validate_spec(tampered, original_doc)


if __name__ == "__main__":
    unittest.main()
