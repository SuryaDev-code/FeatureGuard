"""Unit tests for M9.3C.3 contextual, state-aware CLI next-step guidance."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.llm.base import LLMRequest, LLMResponse


def _clear_extraction_json() -> str:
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


def _ambiguous_extraction_json() -> str:
    return json.dumps(
        {
            "requirements": [
                {
                    "title": "Cancel order",
                    "excerpt": "A customer can cancel an order.",
                    "actor": {
                        "text": "A customer",
                        "provenance": "explicit",
                        "excerpt": "A customer can cancel",
                    },
                    "preconditions": [],
                    "action": {
                        "text": "cancel an order",
                        "provenance": "explicit",
                        "excerpt": "cancel an order",
                    },
                    "expected_outcomes": [
                        {
                            "text": "order cancellation outcome is unclear",
                            "provenance": "inferred",
                        }
                    ],
                    "constraints": [],
                    "invariants": [],
                    "status": "needs_clarification",
                    "ambiguities": [
                        {
                            "code": "AMB-001",
                            "message": "Refund rule is unspecified.",
                            "question_for_user": "Should cancelling an order issue a refund?",
                        }
                    ],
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
                    "var_id": "VAR-STATUS",
                    "entity_name": "Order",
                    "name": "status",
                    "var_type": "enum",
                    "allowed_values": ["DRAFT", "SUBMITTED"],
                    "source_claims": [
                        {
                            "requirement_id": "REQ-001",
                            "claim_ref": "expected_outcomes[0]",
                            "provenance": "explicit",
                        }
                    ],
                    "support_explanation": "Order status variable.",
                }
            ],
            "transitions": [
                {
                    "transition_id": "TR-CREATE",
                    "name": "create_order",
                    "entity_name": "Order",
                    "action_claim": {
                        "requirement_id": "REQ-001",
                        "claim_ref": "action",
                        "provenance": "explicit",
                    },
                    "preconditions": [],
                    "mutations": [
                        {
                            "mutation_id": "MUT-1",
                            "var_id": "VAR-STATUS",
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
                    "support_explanation": "Order creation transition.",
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


def _run(
    argv: list[str],
    *,
    provider_text: str | None = None,
    cwd: Path | None = None,
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    factory = (lambda: _FakeProvider(provider_text)) if provider_text is not None else None
    code = main(argv, stdout=out, stderr=err, provider_factory=factory, cwd=cwd)
    return code, out.getvalue(), err.getvalue()


class CLIGuidanceTests(unittest.TestCase):
    def test_init_and_requirements_guidance_reflects_actual_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "demo_proj"

            # 1. init emits human [NEXT] and JSON next_steps without assuming reqs exist.
            code, out_txt, _ = _run(["init", "Demo", "--path", str(proj)])
            self.assertEqual(code, int(ExitCode.OK))
            self.assertIn("[NEXT] Run:", out_txt)
            self.assertIn("doctor", out_txt)
            self.assertIn("<reqs.txt>", out_txt)

            proj_json = root / "demo_json"
            code_j, out_j, _ = _run(["--json", "init", "DemoJ", "--path", str(proj_json)])
            self.assertEqual(code_j, int(ExitCode.OK))
            init_payload = json.loads(out_j)
            self.assertEqual(init_payload["status"], "created")
            self.assertTrue(init_payload["next_steps"])

            # 2. Ambiguous requirements -> attention guidance to review.
            req_amb = root / "amb.txt"
            req_amb.write_text("A customer can cancel an order.\n", encoding="utf-8")
            code_amb, out_amb, err_amb = _run(
                ["--json", "--project-path", str(proj), "requirements", "analyze", "--file", str(req_amb)],
                provider_text=_ambiguous_extraction_json(),
            )
            self.assertEqual(code_amb, int(ExitCode.OK), err_amb)
            amb_payload = json.loads(out_amb)
            self.assertTrue(amb_payload["clarification_needed"])
            self.assertEqual(amb_payload["next_steps"][0]["priority"], "attention")
            self.assertIn("requirements review", amb_payload["next_steps"][0]["command"])

            # 3. Clear requirements -> info guidance to model generate.
            req_clr = root / "clr.txt"
            req_clr.write_text("A customer can create an order in draft status.\n", encoding="utf-8")
            code_clr, out_clr, err_clr = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "requirements",
                    "analyze",
                    "--file",
                    str(req_clr),
                    "--spec-name",
                    "clear_spec",
                ],
                provider_text=_clear_extraction_json(),
            )
            self.assertEqual(code_clr, int(ExitCode.OK), err_clr)
            clr_payload = json.loads(out_clr)
            self.assertFalse(clr_payload["clarification_needed"])
            self.assertEqual(clr_payload["next_steps"][0]["priority"], "info")
            self.assertIn("model generate clear_spec", clr_payload["next_steps"][0]["command"])

    def test_model_bindings_and_verify_guidance_states(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            _run(["init", "Demo", "--path", str(proj)])

            req_file = root / "reqs.txt"
            req_file.write_text("A customer can create an order in draft status.\n", encoding="utf-8")
            _run(
                ["--project-path", str(proj), "requirements", "analyze", "--file", str(req_file)],
                provider_text=_clear_extraction_json(),
            )

            # 1. AI model generate -> attention guidance (unapproved).
            code_gen, out_gen, err_gen = _run(
                ["--json", "--project-path", str(proj), "model", "generate", "spec", "--ai"],
                provider_text=_enrichment_json(),
            )
            self.assertEqual(code_gen, int(ExitCode.OK), err_gen)
            gen_payload = json.loads(out_gen)
            self.assertEqual(gen_payload["next_steps"][0]["priority"], "attention")
            self.assertIn("model inspect", gen_payload["next_steps"][0]["command"])

            # 2. Export template and submit partial/rejected assessment -> blocked guidance.
            tpl_file = root / "assess.json"
            _run(
                [
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "candidate_model",
                    "--export-template",
                    str(tpl_file),
                ]
            )
            tpl = json.loads(tpl_file.read_text(encoding="utf-8"))
            tpl_rej = json.loads(json.dumps(tpl))
            tpl_rej["assessments"][0]["decision"] = "reject"
            for item in tpl_rej["assessments"][1:]:
                item["decision"] = "confirm"
            rej_file = root / "assess_rej.json"
            rej_file.write_text(json.dumps(tpl_rej), encoding="utf-8")
            code_rej, out_rej, err_rej = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "candidate_model",
                    "--reviewer",
                    "alice",
                    "--assessments-file",
                    str(rej_file),
                ]
            )
            self.assertEqual(code_rej, int(ExitCode.INVALID_USAGE), err_rej)
            rej_payload = json.loads(out_rej)
            self.assertIn("error", rej_payload)
            self.assertIn("hint", rej_payload)

            # 3. Full human confirmation -> info guidance to bindings init.
            for item in tpl["assessments"]:
                item["decision"] = "confirm"
            tpl_file.write_text(json.dumps(tpl), encoding="utf-8")
            code_app, out_app, err_app = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "candidate_model",
                    "--reviewer",
                    "alice",
                    "--assessments-file",
                    str(tpl_file),
                ]
            )
            self.assertEqual(code_app, int(ExitCode.OK), err_app)
            app_payload = json.loads(out_app)
            self.assertTrue(app_payload["is_valid"])
            self.assertIn("bindings init", app_payload["next_steps"][0]["command"])

            # 4. bindings init + bindings import (pending) -> attention guidance.
            b_file = root / "bindings.json"
            code_bi, out_bi, err_bi = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "bindings",
                    "init",
                    "--candidate",
                    "candidate_model",
                    "--out",
                    str(b_file),
                ]
            )
            self.assertEqual(code_bi, int(ExitCode.OK), err_bi)
            bi_payload = json.loads(out_bi)
            self.assertEqual(bi_payload["next_steps"][0]["priority"], "attention")

            code_imp, out_imp, err_imp = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "bindings",
                    "import",
                    "--file",
                    str(b_file),
                    "--name",
                    "bindings",
                ]
            )
            self.assertEqual(code_imp, int(ExitCode.OK), err_imp)
            imp_payload = json.loads(out_imp)
            self.assertEqual(imp_payload["pending_count"], 1)
            self.assertEqual(imp_payload["next_steps"][0]["priority"], "attention")

            # 5. verify with pending bindings -> blocked guidance.
            code_ver_blk, out_ver_blk, _ = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "verify",
                    "--no-target",
                    "--run-id",
                    "run-blocked",
                ]
            )
            self.assertEqual(code_ver_blk, int(ExitCode.GENERAL_FAILURE))
            ver_blk_payload = json.loads(out_ver_blk)
            self.assertEqual(ver_blk_payload["next_steps"][0]["priority"], "blocked")
            self.assertIn("bindings show", ver_blk_payload["next_steps"][0]["command"])

            # 6. Approve bindings and re-run --no-target -> compiled_no_target guidance.
            b_data = json.loads(b_file.read_text(encoding="utf-8"))
            b_data["action_bindings"]["bindings"]["TR-CREATE"]["path_template"] = "/orders"
            b_data["action_bindings"]["bindings"]["TR-CREATE"]["approval_status"] = "approved"
            b_file.write_text(json.dumps(b_data), encoding="utf-8")
            code_imp2, out_imp2, err_imp2 = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "bindings",
                    "import",
                    "--file",
                    str(b_file),
                    "--name",
                    "bindings",
                    "--overwrite",
                ]
            )
            self.assertEqual(code_imp2, int(ExitCode.OK), err_imp2)
            imp2_payload = json.loads(out_imp2)
            self.assertEqual(imp2_payload["approved_count"], 1)
            self.assertIn("verify", imp2_payload["next_steps"][0]["command"])

            code_ver_ok, out_ver_ok, err_ver_ok = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "verify",
                    "--no-target",
                    "--run-id",
                    "run-ok",
                ]
            )
            self.assertEqual(code_ver_ok, int(ExitCode.OK), err_ver_ok)
            ver_ok_payload = json.loads(out_ver_ok)
            self.assertEqual(ver_ok_payload["status"], "compiled_no_target")
            self.assertIn("runs show run-ok", ver_ok_payload["next_steps"][0]["command"])


if __name__ == "__main__":
    unittest.main()
