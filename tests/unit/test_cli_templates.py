"""Unit tests for M9.3B CLI template generation workflows."""

import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.llm.base import LLMRequest, LLMResponse
from featureguard.services import ModelReviewService
from featureguard.stateflow import BindingApprovalStatus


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
                            "message": "Cancellation refund rule is unspecified.",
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
    def __init__(self, payload_text: str) -> None:
        self._payload_text = payload_text

    def generate(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(
            raw_text=self._payload_text,
            provider="fake",
            model="fake-model",
            latency_ms=1.0,
        )


def _run_cli(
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


def _init_project_with_candidate(root: Path, *, clear: bool = True) -> Path:
    proj = root / "demo_proj"
    code, _, err = _run_cli(["init", "DemoProj", "--path", str(proj)])
    assert code == int(ExitCode.OK), err

    req_file = root / "reqs.txt"
    if clear:
        req_file.write_text("A customer can create an order in draft status.\n", encoding="utf-8")
        req_json = _clear_extraction_json()
    else:
        req_file.write_text("A customer can cancel an order.\n", encoding="utf-8")
        req_json = _ambiguous_extraction_json()

    code, _, err = _run_cli(
        ["--project-path", str(proj), "requirements", "analyze", "--file", str(req_file)],
        provider_text=req_json,
    )
    assert code == int(ExitCode.OK), err

    if clear:
        code, _, err = _run_cli(
            [
                "--project-path",
                str(proj),
                "model",
                "generate",
                "spec",
                "--ai",
                "--candidate-name",
                "cand1",
            ],
            provider_text=_enrichment_json(),
        )
        assert code == int(ExitCode.OK), err
    return proj


class CLITemplateGenerationTests(unittest.TestCase):
    def test_bindings_init_generates_pending_template_and_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = _init_project_with_candidate(root, clear=True)
            out_file = root / "templates" / "bindings.json"

            code, out, err = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "bindings",
                    "init",
                    "--candidate",
                    "cand1",
                    "--out",
                    str(out_file),
                ]
            )
            self.assertEqual(code, int(ExitCode.OK), err)
            res = json.loads(out)
            self.assertEqual(res["status"], "exported")
            self.assertEqual(res["transition_count"], 1)
            self.assertEqual(res["approval_status"], "pending_approval")
            self.assertTrue(out_file.exists())

            payload = json.loads(out_file.read_text(encoding="utf-8"))
            binding = payload["action_bindings"]["bindings"]["TR-CREATE"]
            self.assertEqual(binding["transition_id"], "TR-CREATE")
            self.assertEqual(binding["approval_status"], "pending_approval")
            self.assertEqual(binding["origin"], "user_explicit")

            # Overwrite protection blocks second init without --overwrite.
            code_dup, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "bindings",
                    "init",
                    "--candidate",
                    "cand1",
                    "--out",
                    str(out_file),
                ]
            )
            self.assertNotEqual(code_dup, int(ExitCode.OK))

            # --overwrite succeeds.
            code_ow, _, err_ow = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "bindings",
                    "init",
                    "--candidate",
                    "cand1",
                    "--out",
                    str(out_file),
                    "--overwrite",
                ]
            )
            self.assertEqual(code_ow, int(ExitCode.OK), err_ow)

            # Generated template imports cleanly via `bindings import`.
            code_imp, out_imp, err_imp = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "bindings",
                    "import",
                    "--file",
                    str(out_file),
                    "--name",
                    "bindings",
                ]
            )
            self.assertEqual(code_imp, int(ExitCode.OK), err_imp)
            imp_res = json.loads(out_imp)
            self.assertEqual(imp_res["binding_count"], 1)

            # Imported placeholder bindings remain PENDING_APPROVAL and cannot be used for verification.
            loaded_bindings, _ = ModelReviewService().load_bindings(proj, "bindings")
            self.assertEqual(
                loaded_bindings["TR-CREATE"].approval_status,
                BindingApprovalStatus.PENDING_APPROVAL,
            )
            self.assertEqual(loaded_bindings["TR-CREATE"].path_template, "/TODO/TR-CREATE")

            # Even if candidate is approved, verify fails closed on PENDING_APPROVAL placeholder bindings.
            tpl_file = root / "cand1_assessments.json"
            code_exp, _, err_exp = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "cand1",
                    "--export-template",
                    str(tpl_file),
                ]
            )
            self.assertEqual(code_exp, int(ExitCode.OK), err_exp)
            tpl_data = json.loads(tpl_file.read_text(encoding="utf-8"))
            for item in tpl_data["assessments"]:
                item["decision"] = "confirm"
            tpl_file.write_text(json.dumps(tpl_data), encoding="utf-8")
            code_app, _, err_app = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "cand1",
                    "--reviewer",
                    "alice",
                    "--assessments-file",
                    str(tpl_file),
                ]
            )
            self.assertEqual(code_app, int(ExitCode.OK), err_app)
            code_ver, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "verify",
                    "--candidate",
                    "cand1",
                    "--bindings",
                    "bindings",
                    "--no-target",
                ]
            )
            self.assertNotEqual(code_ver, int(ExitCode.OK))

    def test_bindings_init_missing_candidate_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = _init_project_with_candidate(root, clear=True)
            out_file = root / "bindings.json"

            code_missing, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "bindings",
                    "init",
                    "--candidate",
                    "nonexistent",
                    "--out",
                    str(out_file),
                ]
            )
            self.assertEqual(code_missing, int(ExitCode.PROJECT_INVALID))
            self.assertFalse(out_file.exists())

            real_target = root / "real.json"
            real_target.write_text("{}", encoding="utf-8")
            symlink_path = root / "link.json"
            try:
                os.symlink(real_target, symlink_path)
            except OSError:
                return
            code_sym, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "bindings",
                    "init",
                    "--candidate",
                    "cand1",
                    "--out",
                    str(symlink_path),
                    "--overwrite",
                ]
            )
            self.assertNotEqual(code_sym, int(ExitCode.OK))

    def test_model_approve_export_template_readonly_and_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = _init_project_with_candidate(root, clear=True)
            tpl_file = root / "assessments.json"

            # --reviewer is not required when --export-template is used.
            code, out, err = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "cand1",
                    "--export-template",
                    str(tpl_file),
                ]
            )
            self.assertEqual(code, int(ExitCode.OK), err)
            res = json.loads(out)
            self.assertEqual(res["status"], "exported")
            self.assertEqual(res["initial_status"], "unresolved")
            self.assertGreaterEqual(res["element_count"], 3)

            # Read-only check: no approval artifact created.
            svc = ModelReviewService()
            cand = svc.load_candidate(proj, "cand1")
            self.assertEqual(cand.lifecycle_state.value, "awaiting_review")
            self.assertFalse((proj / "approvals" / "approval.json").exists())

            tpl = json.loads(tpl_file.read_text(encoding="utf-8"))
            self.assertEqual(tpl["candidate_id"], cand.candidate_id)
            self.assertEqual(tpl["candidate_version"], cand.candidate_version)
            for item in tpl["assessments"]:
                self.assertEqual(item["decision"], "unresolved")

            # Overwrite protection works.
            code_dup, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "cand1",
                    "--export-template",
                    str(tpl_file),
                ]
            )
            self.assertNotEqual(code_dup, int(ExitCode.OK))

            # Mismatched candidate_id fails closed on submit.
            bad_tpl = dict(tpl)
            bad_tpl["candidate_id"] = "WRONG-CANDIDATE"
            bad_file = root / "bad_assessments.json"
            bad_file.write_text(json.dumps(bad_tpl), encoding="utf-8")
            code_bad, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "cand1",
                    "--reviewer",
                    "alice",
                    "--assessments-file",
                    str(bad_file),
                ]
            )
            self.assertEqual(code_bad, int(ExitCode.INVALID_USAGE))

            # Mismatched candidate_version (stale template) fails closed on submit.
            stale_tpl = json.loads(json.dumps(tpl))
            stale_tpl["candidate_version"] = cand.candidate_version + 1
            for item in stale_tpl["assessments"]:
                item["decision"] = "confirm"
            stale_file = root / "stale_assessments.json"
            stale_file.write_text(json.dumps(stale_tpl), encoding="utf-8")
            code_stale, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "cand1",
                    "--reviewer",
                    "alice",
                    "--assessments-file",
                    str(stale_file),
                ]
            )
            self.assertEqual(code_stale, int(ExitCode.INVALID_USAGE))

            # Confirm all entries and submit cleanly.
            for item in tpl["assessments"]:
                item["decision"] = "confirm"
            tpl_file.write_text(json.dumps(tpl), encoding="utf-8")
            code_app, out_app, err_app = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "cand1",
                    "--reviewer",
                    "alice",
                    "--assessments-file",
                    str(tpl_file),
                ]
            )
            self.assertEqual(code_app, int(ExitCode.OK), err_app)
            app_res = json.loads(out_app)
            self.assertTrue(app_res["is_valid"])
            self.assertEqual(app_res["status"], "valid")

    def test_model_approve_requires_reviewer_without_export_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = _init_project_with_candidate(root, clear=True)
            code, _, _ = _run_cli(
                ["--project-path", str(proj), "model", "approve", "cand1"]
            )
            self.assertEqual(code, int(ExitCode.INVALID_USAGE))

    def test_requirements_review_export_template_with_and_without_ambiguities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Clear spec -> no file created, actionable message returned.
            proj_clear = _init_project_with_candidate(root / "clear", clear=True)
            clear_tpl = root / "clear_clarifications.json"
            code_clr, out_clr, err_clr = _run_cli(
                [
                    "--project-path",
                    str(proj_clear),
                    "requirements",
                    "review",
                    "spec",
                    "--export-template",
                    str(clear_tpl),
                ]
            )
            self.assertEqual(code_clr, int(ExitCode.OK), err_clr)
            self.assertIn("No pending ambiguities", out_clr)
            self.assertFalse(clear_tpl.exists())

            # 2. Ambiguous spec -> exports unresolved items and round-trips into --answer-file.
            proj_amb = _init_project_with_candidate(root / "amb", clear=False)
            amb_tpl = root / "amb_clarifications.json"
            code_exp, out_exp, err_exp = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj_amb),
                    "requirements",
                    "review",
                    "spec",
                    "--export-template",
                    str(amb_tpl),
                ]
            )
            self.assertEqual(code_exp, int(ExitCode.OK), err_exp)
            exp_res = json.loads(out_exp)
            self.assertTrue(exp_res["exported"])
            self.assertEqual(exp_res["ambiguity_count"], 1)
            self.assertTrue(amb_tpl.exists())

            items = json.loads(amb_tpl.read_text(encoding="utf-8"))
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["requirement_id"], "REQ-001")
            self.assertEqual(items[0]["answer"], "")
            self.assertFalse(items[0]["resolved"])

            # Overwrite protection blocks second export without --overwrite.
            code_dup, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj_amb),
                    "requirements",
                    "review",
                    "spec",
                    "--export-template",
                    str(amb_tpl),
                ]
            )
            self.assertNotEqual(code_dup, int(ExitCode.OK))

            # Conflicting flags rejected.
            code_conflict, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj_amb),
                    "requirements",
                    "review",
                    "spec",
                    "--export-template",
                    str(amb_tpl),
                    "--answer-file",
                    str(amb_tpl),
                ]
            )
            self.assertEqual(code_conflict, int(ExitCode.INVALID_USAGE))

            # Fill answer & resolved=True, then apply via --answer-file.
            items[0]["answer"] = "Cancelling an order issues a full refund."
            items[0]["resolved"] = True
            amb_tpl.write_text(json.dumps(items), encoding="utf-8")
            code_ans, out_ans, err_ans = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj_amb),
                    "requirements",
                    "review",
                    "spec",
                    "--answer-file",
                    str(amb_tpl),
                    "--overwrite",
                ]
            )
            self.assertEqual(code_ans, int(ExitCode.OK), err_ans)
            ans_res = json.loads(out_ans)
            self.assertEqual(ans_res["clarifications_applied"], 1)
            self.assertFalse(ans_res["clarification_needed"])


if __name__ == "__main__":
    unittest.main()
