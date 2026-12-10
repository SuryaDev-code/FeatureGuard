"""Offline unit tests for Requirement Intelligence sectionizer, prompts, and analyzer."""

import json
import unittest

from featureguard.llm.base import LLMRequest, LLMResponse, LLMTimeoutError
from featureguard.requirements import (
    EvaluabilityKind,
    ProvenanceKind,
    RequirementExtractionError,
    RequirementStatus,
    analyze_requirements,
    compute_text_hashes,
    sectionize_text,
    validate_spec,
)
from featureguard.requirements.prompts import build_extraction_prompts


class _FakeLLMProvider:
    """Deterministic fake LLMProvider returning scripted responses."""

    def __init__(self, responses: list[str | Exception]) -> None:
        self._responses = list(responses)
        self.requests: list[LLMRequest] = []

    def generate(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        if not self._responses:
            raise AssertionError("No more fake responses configured.")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return LLMResponse(
            raw_text=item,
            provider="fake",
            model="fake-model",
            latency_ms=1.0,
        )


class TestSectionizerAndPrompts(unittest.TestCase):
    """Tests for deterministic sectionization and prompt construction."""

    def test_markdown_sectionization_preserves_preamble_fences_and_offsets(self) -> None:
        text = (
            "Intro preamble line.\n"
            "# Auth\n"
            "Users can login.\n"
            "```\n# Not a heading\n```\n"
            "## Orders\n"
            "Customers can cancel orders.\n"
        )
        sections = sectionize_text(text)
        self.assertEqual(len(sections), 3)
        self.assertIsNone(sections[0].heading)
        self.assertEqual(sections[0].line_start, 1)
        self.assertEqual(sections[1].heading, "Auth")
        self.assertEqual(sections[2].heading, "Orders")
        for sec in sections:
            self.assertEqual(text[sec.char_start : sec.char_end], sec.text)

    def test_plain_text_without_headings_produces_single_section(self) -> None:
        text = "Plain line one.\nPlain line two."
        sections = sectionize_text(text)
        self.assertEqual(len(sections), 1)
        self.assertIsNone(sections[0].heading)
        self.assertEqual(sections[0].char_start, 0)
        self.assertEqual(sections[0].char_end, len(text))
        self.assertEqual(sections[0].line_start, 1)
        self.assertEqual(sections[0].line_end, 2)

        sys_p, usr_p = build_extraction_prompts(sections[0])
        self.assertIn("NEVER invent actors", sys_p)
        self.assertIn("Plain line one.", usr_p)


class TestAnalyzeRequirementsPipeline(unittest.TestCase):
    """Offline tests for analyze_requirements end-to-end pipeline."""

    def test_valid_extraction_with_identical_excerpts_across_sections(self) -> None:
        raw_text = (
            "# Orders\r\n"
            "User must be logged in.\r\n"
            "A customer can create an order and receives a confirmation.\r\n"
            "# Profile\r\n"
            "User must be logged in.\r\n"
            "A user can view their profile.\r\n"
        )
        _, orig_hash, norm_hash = compute_text_hashes(raw_text)

        sec1_json = json.dumps(
            {
                "requirements": [
                    {
                        "title": "Create order",
                        "excerpt": "A customer can create an order and receives a confirmation.",
                        "actor": {"text": "customer", "provenance": "explicit"},
                        "preconditions": [
                            {
                                "text": "User must be logged in.",
                                "provenance": "explicit",
                                "excerpt": "User must be logged in.",
                            }
                        ],
                        "action": {"text": "create an order", "provenance": "explicit"},
                        "expected_outcomes": [
                            {"text": "receives a confirmation", "provenance": "explicit"}
                        ],
                        "constraints": [],
                        "invariants": [
                            {
                                "description": "Orders require authentication.",
                                "provenance": "explicit",
                                "evaluability": "human_readable_only",
                                "structured_condition": None,
                                "excerpt": "User must be logged in.",
                            }
                        ],
                        "status": "clear",
                        "ambiguities": [],
                    }
                ],
                "global_invariants": [],
            }
        )
        sec2_json = json.dumps(
            {
                "requirements": [
                    {
                        "title": "View profile",
                        "excerpt": "A user can view their profile.",
                        "actor": {"text": "user", "provenance": "explicit"},
                        "preconditions": [
                            {
                                "text": "User must be logged in.",
                                "provenance": "explicit",
                                "excerpt": "User must be logged in.",
                            }
                        ],
                        "action": {"text": "view their profile", "provenance": "explicit"},
                        "expected_outcomes": [
                            {"text": "profile details", "provenance": "unspecified"}
                        ],
                        "constraints": [],
                        "invariants": [],
                        "status": "clear",  # Must be downgraded by CLEAR safeguard
                        "ambiguities": [],
                    }
                ],
                "global_invariants": [],
            }
        )

        provider = _FakeLLMProvider([sec1_json, sec2_json])
        spec = analyze_requirements(raw_text, provider)

        self.assertEqual(spec.original_text_sha256, orig_hash)
        self.assertEqual(spec.normalized_text_sha256, norm_hash)
        self.assertEqual([r.requirement_id for r in spec.requirements], ["REQ-001", "REQ-002"])
        self.assertIs(spec.requirements[0].status, RequirementStatus.CLEAR)
        # Same excerpt in different sections resolved to different offsets
        self.assertNotEqual(
            spec.requirements[0].preconditions[0].source_span,
            spec.requirements[1].preconditions[0].source_span,
        )
        # Second requirement had no explicit outcome -> downgraded from clear to needs_clarification
        self.assertIs(spec.requirements[1].status, RequirementStatus.NEEDS_CLARIFICATION)
        self.assertTrue(len(spec.clarification_questions) >= 1)
        validate_spec(spec, raw_text)

    def test_inferred_claim_with_matching_excerpt_remains_inferred(self) -> None:
        text = "A customer can cancel an order."
        payload = json.dumps(
            {
                "requirements": [
                    {
                        "title": "Cancel order",
                        "excerpt": "A customer can cancel an order.",
                        "actor": {"text": "customer", "provenance": "explicit"},
                        "preconditions": [],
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
                        "status": "clear",
                        "ambiguities": [],
                    }
                ],
                "global_invariants": [],
            }
        )
        spec = analyze_requirements(text, _FakeLLMProvider([payload]))
        req = spec.requirements[0]
        self.assertIs(req.expected_outcomes[0].provenance, ProvenanceKind.INFERRED)
        self.assertIsNotNone(req.expected_outcomes[0].source_span)
        self.assertIs(req.status, RequirementStatus.NEEDS_CLARIFICATION)

    def test_conflicting_claim_forces_conflicting_status(self) -> None:
        text = "Orders are deleted immediately. Orders are retained for 30 days."
        payload = json.dumps(
            {
                "requirements": [
                    {
                        "title": "Order deletion policy",
                        "excerpt": text,
                        "actor": None,
                        "preconditions": [],
                        "action": {
                            "text": "delete orders",
                            "provenance": "explicit",
                            "excerpt": "Orders are deleted immediately.",
                        },
                        "expected_outcomes": [
                            {"text": "deleted vs retained", "provenance": "conflicting"}
                        ],
                        "constraints": [],
                        "invariants": [],
                        "status": "needs_clarification",
                        "ambiguities": [
                            {
                                "code": "CONFLICT",
                                "message": "Contradictory retention rules.",
                                "question_for_user": "Are orders deleted immediately or retained?",
                            }
                        ],
                    }
                ],
                "global_invariants": [],
            }
        )
        spec = analyze_requirements(text, _FakeLLMProvider([payload]))
        self.assertIs(spec.requirements[0].status, RequirementStatus.CONFLICTING)

    def test_repeated_excerpt_within_single_section_rejected(self) -> None:
        text = "User can login.\nUser can login."
        payload = json.dumps(
            {
                "requirements": [
                    {
                        "title": "Login",
                        "excerpt": "User can login.",
                        "actor": None,
                        "preconditions": [],
                        "action": {"text": "login", "provenance": "explicit"},
                        "expected_outcomes": [],
                        "constraints": [],
                        "invariants": [],
                        "status": "needs_clarification",
                        "ambiguities": [],
                    }
                ]
            }
        )
        with self.assertRaises(RequirementExtractionError):
            analyze_requirements(
                text, _FakeLLMProvider([payload]), max_repair_attempts=0
            )

    def test_bounded_repair_succeeds_once_and_fails_after_limit(self) -> None:
        text = "User can logout and receives 200."
        valid_payload = json.dumps(
            {
                "requirements": [
                    {
                        "title": "Logout",
                        "excerpt": text,
                        "actor": {"text": "User", "provenance": "explicit"},
                        "preconditions": [],
                        "action": {"text": "logout", "provenance": "explicit"},
                        "expected_outcomes": [
                            {"text": "receives 200", "provenance": "explicit"}
                        ],
                        "constraints": [],
                        "invariants": [],
                        "status": "clear",
                        "ambiguities": [],
                    }
                ],
                "global_invariants": [],
            }
        )
        provider_ok = _FakeLLMProvider(["not-json", valid_payload])
        spec = analyze_requirements(text, provider_ok, max_repair_attempts=1)
        self.assertEqual(len(provider_ok.requests), 2)
        self.assertEqual(spec.requirements[0].title, "Logout")

        provider_fail = _FakeLLMProvider(["not-json", "still-not-json", valid_payload])
        with self.assertRaises(RequirementExtractionError):
            analyze_requirements(text, provider_fail, max_repair_attempts=1)
        # Must stop after 1 initial + 1 repair = 2 calls (never calls the 3rd response)
        self.assertEqual(len(provider_fail.requests), 2)

    def test_provider_error_wrapped_without_leaking_prompt_text(self) -> None:
        secret_spec = "CONFIDENTIAL_BANKING_SPEC_999"
        provider = _FakeLLMProvider([LLMTimeoutError("timed out")])
        with self.assertRaises(RequirementExtractionError) as ctx:
            analyze_requirements(secret_spec, provider)
        self.assertNotIn(secret_spec, str(ctx.exception))

    def test_ungrounded_explicit_claim_rejected(self) -> None:
        text = "A customer can cancel an order."
        bad_payload = json.dumps(
            {
                "requirements": [
                    {
                        "title": "Cancel order",
                        "excerpt": text,
                        "actor": {"text": "customer", "provenance": "explicit"},
                        "preconditions": [],
                        "action": {"text": "cancel an order", "provenance": "explicit"},
                        "expected_outcomes": [
                            {"text": "Automatic refund issued", "provenance": "explicit"}
                        ],
                        "constraints": [],
                        "invariants": [],
                        "status": "clear",
                        "ambiguities": [],
                    }
                ],
                "global_invariants": [],
            }
        )
        with self.assertRaises(RequirementExtractionError):
            analyze_requirements(
                text, _FakeLLMProvider([bad_payload]), max_repair_attempts=0
            )

    def test_harmless_inferred_constraint_allows_clear_when_action_and_outcome_explicit(self) -> None:
        text = "User can logout and receives 200."
        payload = json.dumps(
            {
                "requirements": [
                    {
                        "title": "Logout",
                        "excerpt": text,
                        "actor": {"text": "User", "provenance": "explicit"},
                        "preconditions": [],
                        "action": {"text": "logout", "provenance": "explicit"},
                        "expected_outcomes": [
                            {"text": "receives 200", "provenance": "explicit"}
                        ],
                        "constraints": [
                            {"text": "Session cookie cleared", "provenance": "inferred"}
                        ],
                        "invariants": [],
                        "status": "clear",
                        "ambiguities": [],
                    }
                ],
                "global_invariants": [],
            }
        )
        spec = analyze_requirements(text, _FakeLLMProvider([payload]))
        self.assertIs(spec.requirements[0].status, RequirementStatus.CLEAR)

    def test_tilde_fence_and_empty_heading_section_handled(self) -> None:
        text = "# Empty\n# Real\n~~~\n# Not heading\n~~~\nUser can login."
        sections = sectionize_text(text)
        self.assertEqual([s.heading for s in sections], ["Empty", "Real"])
        for sec in sections:
            self.assertEqual(text[sec.char_start : sec.char_end], sec.text)


if __name__ == "__main__":
    unittest.main()
