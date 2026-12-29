"""Unit tests for M8.4 `featureguard model` CLI commands."""

from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.llm.base import LLMRequest, LLMResponse
from featureguard.requirements import ProvenanceKind
from featureguard.services import ModelReviewService
from featureguard.stateflow import (
    ClaimSourceRef,
    ElementSupportAssessment,
    SemanticSupportStatus,
    StateEntity,
)


def _extraction_json() -> str:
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
                    "status": "clear",
                    "ambiguities": [],
                }
            ]
        }
    )


def _enrichment_json() -> str:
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
                    "support_explanation": "Status field.",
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
                    "support_explanation": "Creates order in draft status.",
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


class TestCLIModels(unittest.TestCase):
    def test_deterministic_and_ai_generation_inspect_approval_and_stale_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            main(["init", "ModProj", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO())
            main(
                ["--project-path", str(proj), "requirements", "analyze"],
                provider_factory=lambda: _FakeProvider(_extraction_json()),
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                stdin=io.StringIO("A customer can create an order in draft status."),
            )

            # 1. Deterministic generation
            out_det = io.StringIO()
            code_det = main(
                ["--json", "--project-path", str(proj), "model", "generate", "spec"],
                stdout=out_det,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_det, int(ExitCode.OK))
            det_data = json.loads(out_det.getvalue())
            self.assertEqual(det_data["mode"], "deterministic")
            self.assertTrue(det_data["is_structurally_valid"])

            # 2. AI-enriched generation (must remain unapproved)
            out_ai = io.StringIO()
            code_ai = main(
                ["--json", "--project-path", str(proj), "model", "generate", "spec", "--ai"],
                provider_factory=lambda: _FakeProvider(_enrichment_json()),
                stdout=out_ai,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_ai, int(ExitCode.OK))
            ai_data = json.loads(out_ai.getvalue())
            self.assertEqual(ai_data["mode"], "ai_enriched")
            self.assertFalse(ai_data["approved"])

            # 3. Inspect candidate
            out_insp = io.StringIO()
            code_insp = main(
                ["--project-path", str(proj), "model", "inspect", "candidate_model"],
                stdout=out_insp,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_insp, int(ExitCode.OK))
            self.assertIn("ai_proposed_unreviewed", out_insp.getvalue())
            self.assertIn("TR-CREATE", out_insp.getvalue())

            # 4. Approval without required assessments must fail (--json without --assessments-file)
            err_missing = io.StringIO()
            code_missing = main(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "candidate_model",
                    "--reviewer",
                    "alice",
                ],
                stdout=io.StringIO(),
                stderr=err_missing,
            )
            self.assertEqual(code_missing, int(ExitCode.INVALID_USAGE))

            # Incomplete assessments file must fail
            bad_assess = Path(tmp) / "bad_assess.json"
            bad_assess.write_text(json.dumps({"entity:ENT-ORDER": "confirm"}), encoding="utf-8")
            err_incomplete = io.StringIO()
            code_incomplete = main(
                [
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "candidate_model",
                    "--reviewer",
                    "alice",
                    "--assessments-file",
                    str(bad_assess),
                ],
                stdout=io.StringIO(),
                stderr=err_incomplete,
            )
            self.assertEqual(code_incomplete, int(ExitCode.INVALID_USAGE))

            # 5. Interactive per-element review & approval
            cand = ModelReviewService().load_candidate(proj, "candidate_model")
            n_elems = len(cand.element_assessments)
            interactive_answers = "c\n" * n_elems + "yes\n"
            out_app = io.StringIO()
            code_app = main(
                [
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "candidate_model",
                    "--reviewer",
                    "alice",
                    "--notes",
                    "Verified all elements.",
                ],
                stdout=out_app,
                stderr=io.StringIO(),
                stdin=io.StringIO(interactive_answers),
            )
            self.assertEqual(code_app, int(ExitCode.OK))
            self.assertIn("Candidate Approved", out_app.getvalue())

            # 6. Inspect shows valid approval
            out_insp2 = io.StringIO()
            self.assertEqual(
                main(
                    ["--json", "--project-path", str(proj), "model", "inspect", "candidate_model"],
                    stdout=out_insp2,
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )
            insp2 = json.loads(out_insp2.getvalue())
            self.assertTrue(insp2["approval"]["is_valid"])

            # 7. Modify candidate -> prior approval becomes stale
            assert cand.model is not None
            modified_model = replace(
                cand.model,
                entities=(
                    *cand.model.entities,
                    StateEntity(
                        entity_id="ENT-CUSTOMER",
                        name="Customer",
                        source_claims=(
                            ClaimSourceRef(
                                requirement_id="REQ-001",
                                claim_ref="actor",
                                provenance=ProvenanceKind.EXPLICIT,
                            ),
                        ),
                    ),
                ),
            )
            ModelReviewService().modify_candidate(
                proj,
                "candidate_model",
                modified_model,
                modified_assessments=[
                    *cand.element_assessments,
                    ElementSupportAssessment(
                        element_kind="entity",
                        element_id="ENT-CUSTOMER",
                        source_claims=(
                            ClaimSourceRef(
                                requirement_id="REQ-001",
                                claim_ref="actor",
                                provenance=ProvenanceKind.EXPLICIT,
                            ),
                        ),
                        semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                        support_explanation="Added customer.",
                    ),
                ],
                overwrite=True,
            )

            out_stale = io.StringIO()
            self.assertEqual(
                main(
                    ["--json", "--project-path", str(proj), "model", "inspect", "candidate_model"],
                    stdout=out_stale,
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )
            stale_data = json.loads(out_stale.getvalue())
            self.assertFalse(stale_data["approval"]["is_valid"])

    def test_model_generate_invalidated_does_not_suggest_approve(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            proj = Path(tmpdir) / "proj"
            self.assertEqual(
                main(
                    ["init", "InvalidCandProj", "--path", str(proj)],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )
            req_file = Path(tmpdir) / "reqs.txt"
            req_file.write_text("A customer can create an order in draft status.", encoding="utf-8")

            class _ExtractProvider:
                def generate(self, request: LLMRequest) -> LLMResponse:
                    return LLMResponse(_extraction_json(), "fake", "fake-model", 1.0)

            self.assertEqual(
                main(
                    [
                        "--project-path",
                        str(proj),
                        "requirements",
                        "analyze",
                        "--file",
                        str(req_file),
                        "--spec-name",
                        "spec",
                    ],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                    provider_factory=_ExtractProvider,
                ),
                int(ExitCode.OK),
            )

            class _InvalidatingProvider:
                def generate(self, request: LLMRequest) -> LLMResponse:
                    return LLMResponse(
                        raw_text='{"entities": "not-a-list"}',
                        provider="fake",
                        model="fake-model",
                        latency_ms=1.0,
                    )

            out_json = io.StringIO()
            code = main(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "model",
                    "generate",
                    "spec",
                    "--ai",
                    "--candidate-name",
                    "bad_cand",
                ],
                stdout=out_json,
                stderr=io.StringIO(),
                provider_factory=_InvalidatingProvider,
            )
            self.assertEqual(code, int(ExitCode.OK))
            data = json.loads(out_json.getvalue())
            self.assertEqual(data["lifecycle_state"], "invalidated")
            next_cmds = [step["command"] for step in data["next_steps"]]
            self.assertTrue(any("model inspect bad_cand" in c for c in next_cmds))
            self.assertTrue(any("model generate spec --ai" in c for c in next_cmds))
            self.assertFalse(any("model approve" in c for c in next_cmds))


if __name__ == "__main__":
    unittest.main()
