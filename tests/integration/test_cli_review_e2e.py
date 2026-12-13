"""End-to-end integration tests for M8.4 CLI Requirements & Model Review."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.llm.base import LLMRequest, LLMResponse


def _req_payload() -> str:
    return json.dumps(
        {
            "requirements": [
                {
                    "title": "Create order",
                    "excerpt": "A customer can create an order in draft status.",
                    "actor": {
                        "text": "A customer",
                        "provenance": "explicit",
                        "excerpt": "A customer can create",
                    },
                    "preconditions": [],
                    "action": {
                        "text": "create an order",
                        "provenance": "explicit",
                        "excerpt": "create an order",
                    },
                    "expected_outcomes": [
                        {
                            "text": "order is in draft status",
                            "provenance": "explicit",
                            "excerpt": "in draft status",
                        }
                    ],
                    "constraints": [],
                    "invariants": [],
                    "status": "needs_clarification",
                    "ambiguities": [
                        {
                            "code": "AMB-001",
                            "message": "Currency unspecified.",
                            "question_for_user": "Which currency should orders use?",
                        }
                    ],
                }
            ]
        }
    )


def _model_payload() -> str:
    return json.dumps(
        {
            "entities": [
                {
                    "entity_id": "ENT-ORDER",
                    "name": "Order",
                    "source_claims": [
                        {
                            "requirement_id": "REQ-001",
                            "claim_ref": "action",
                            "provenance": "explicit",
                        }
                    ],
                    "support_explanation": "Order domain entity.",
                }
            ],
            "variables": [
                {
                    "var_id": "order.status",
                    "entity_name": "Order",
                    "name": "status",
                    "var_type": "enum",
                    "allowed_values": ["DRAFT"],
                    "source_claims": [
                        {
                            "requirement_id": "REQ-001",
                            "claim_ref": "expected_outcomes[0]",
                            "provenance": "explicit",
                        }
                    ],
                    "support_explanation": "Order status.",
                }
            ],
            "transitions": [
                {
                    "transition_id": "TR-CREATE",
                    "name": "Create Order",
                    "entity_name": "Order",
                    "action_claim": {
                        "requirement_id": "REQ-001",
                        "claim_ref": "action",
                        "provenance": "explicit",
                    },
                    "mutations": [
                        {
                            "mutation_id": "M-1",
                            "var_id": "order.status",
                            "operation": "set",
                            "operand": "DRAFT",
                            "source_claim": {
                                "requirement_id": "REQ-001",
                                "claim_ref": "expected_outcomes[0]",
                                "provenance": "explicit",
                            },
                            "support_explanation": "Sets status to DRAFT.",
                        }
                    ],
                    "lifecycle_effect": {
                        "entity_name": "Order",
                        "operation": "create",
                        "source_claim": {
                            "requirement_id": "REQ-001",
                            "claim_ref": "action",
                            "provenance": "explicit",
                        },
                    },
                    "expected_statuses": [
                        {
                            "status_code": 201,
                            "source_claim": {
                                "requirement_id": "REQ-001",
                                "claim_ref": "expected_outcomes[0]",
                                "provenance": "explicit",
                            },
                        }
                    ],
                    "expected_observations": [
                        {
                            "kind": "json_field_equals",
                            "json_path": "$.status",
                            "expected": "DRAFT",
                            "source_claim": {
                                "requirement_id": "REQ-001",
                                "claim_ref": "expected_outcomes[0]",
                                "provenance": "explicit",
                            },
                        }
                    ],
                    "support_explanation": "Creates draft order.",
                }
            ],
            "invariants": [],
        }
    )


class _FakeProvider:
    def __init__(self, payload: str) -> None:
        self._payload = payload

    def generate(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(
            raw_text=self._payload,
            provider="fake",
            model="fake-model",
            latency_ms=1.0,
        )


class TestCLIReviewE2E(unittest.TestCase):
    def test_end_to_end_requirements_and_model_review_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "review-proj"
            self.assertEqual(
                main(["init", "ReviewApp", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO()),
                int(ExitCode.OK),
            )

            req_file = Path(tmp) / "spec.txt"
            req_file.write_text("A customer can create an order in draft status.", encoding="utf-8")

            # 1. Analyze requirements
            self.assertEqual(
                main(
                    [
                        "--project-path",
                        str(proj),
                        "requirements",
                        "analyze",
                        "--file",
                        str(req_file),
                    ],
                    provider_factory=lambda: _FakeProvider(_req_payload()),
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )

            # 2. Apply clarifications via --answer-file
            ans_file = Path(tmp) / "answers.json"
            ans_file.write_text(
                json.dumps(
                    [
                        {
                            "clarification_id": "CLR-001",
                            "requirement_id": "REQ-001",
                            "question": "Which currency should orders use?",
                            "answer": "USD",
                            "target_field": "constraints",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                main(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "requirements",
                        "review",
                        "spec",
                        "--answer-file",
                        str(ans_file),
                        "--overwrite",
                    ],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )

            # 3. Generate AI-enriched candidate
            self.assertEqual(
                main(
                    ["--project-path", str(proj), "model", "generate", "spec", "--ai"],
                    provider_factory=lambda: _FakeProvider(_model_payload()),
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )

            # 4. Inspect candidate and extract element keys
            insp_out = io.StringIO()
            self.assertEqual(
                main(
                    ["--json", "--project-path", str(proj), "model", "inspect", "candidate_model"],
                    stdout=insp_out,
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )
            insp_data = json.loads(insp_out.getvalue())
            decisions = {
                f"{a['element_kind']}:{a['element_id']}": "confirm"
                for a in insp_data["element_assessments"]
            }
            assess_file = Path(tmp) / "assessments.json"
            assess_file.write_text(json.dumps(decisions), encoding="utf-8")

            # 5. Approve candidate via --assessments-file
            app_out = io.StringIO()
            self.assertEqual(
                main(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "model",
                        "approve",
                        "candidate_model",
                        "--reviewer",
                        "reviewer-1",
                        "--assessments-file",
                        str(assess_file),
                    ],
                    stdout=app_out,
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )
            app_data = json.loads(app_out.getvalue())
            self.assertTrue(app_data["is_valid"])
            self.assertEqual(len(app_data["approval_fingerprint"]), 64)


if __name__ == "__main__":
    unittest.main()
