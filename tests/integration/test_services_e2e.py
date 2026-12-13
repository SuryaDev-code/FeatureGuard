"""End-to-end integration tests for M8.2 Application Service Layer."""

from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest

from featureguard.llm.base import LLMRequest, LLMResponse, ProviderHealthResult
from featureguard.oracle.models import OracleVerdictKind
from featureguard.orchestrator import WorkflowStatus
from featureguard.requirements import ClarificationInput, ProvenanceKind
from featureguard.services import (
    DoctorService,
    ModelReviewService,
    ProjectService,
    ReportService,
    RequirementReviewService,
    VerificationService,
)
from featureguard.stateflow import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    ElementSupportAssessment,
    SemanticSupportStatus,
    StateEntity,
)


class _OrderAPIHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/orders":
            body = json.dumps(
                {"id": "ord-1", "status": "DRAFT", "currency": "USD"}
            ).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def _extraction_payload() -> str:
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


def _enrichment_payload() -> str:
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
                    "support_explanation": "Order status variable.",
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
                            "support_explanation": "Sets order status to DRAFT.",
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
                        },
                        {
                            "kind": "json_field_equals",
                            "json_path": "$.currency",
                            "expected": "USD",
                            "source_claim": {
                                "requirement_id": "REQ-001",
                                "claim_ref": "constraints[0]",
                                "provenance": "clarified",
                                "clarification_id": "CLR-001",
                            },
                        },
                    ],
                    "support_explanation": "Creates an order in draft status.",
                }
            ],
            "invariants": [],
        }
    )


class _FakeProvider:
    def __init__(self, response_text: str) -> None:
        self._response_text = response_text

    def generate(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(
            raw_text=self._response_text,
            model="fake-model",
            provider="fake",
            latency_ms=1.0,
        )

    def check_health(self) -> ProviderHealthResult:
        return ProviderHealthResult(
            provider="fake",
            model="fake-model",
            server_reachable=True,
            model_available=True,
        )


class TestServicesEndToEnd(unittest.TestCase):
    def test_full_service_workflow_and_stale_approval_rejection(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _OrderAPIHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            proj_svc = ProjectService()
            req_svc = RequirementReviewService()
            model_svc = ModelReviewService(req_svc)
            ver_svc = VerificationService(req_svc, model_svc)
            rep_svc = ReportService(ver_svc)
            doc_svc = DoctorService()

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "e2e_proj"
                proj_svc.create_project(root, "E2E Store")

                # 1. Analyze requirements
                analysis = req_svc.analyze_requirements(
                    root,
                    "A customer can create an order in draft status.",
                    _FakeProvider(_extraction_payload()),
                )
                self.assertTrue(analysis.clarification_needed)

                # 2. Apply clarification
                clarified = req_svc.apply_clarifications(
                    root,
                    [
                        ClarificationInput(
                            clarification_id="CLR-001",
                            requirement_id="REQ-001",
                            question="Which currency should orders use?",
                            answer="USD",
                            target_field="constraints",
                        )
                    ],
                    overwrite=True,
                )
                self.assertFalse(clarified.clarification_needed)

                # 3. Enrich model
                cand = model_svc.enrich_model(
                    root,
                    _FakeProvider(_enrichment_payload()),
                )
                self.assertEqual(cand.result.candidate_version, 1)

                # 4. Approve model
                reviewed = [
                    replace(a, semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED)
                    for a in cand.result.element_assessments
                ]
                approval = model_svc.approve_candidate(
                    root,
                    "candidate_model",
                    reviewer_id="reviewer-1",
                    reviewed_assessments=reviewed,
                )
                self.assertTrue(approval.verification.is_valid)

                # 5. Save secret-safe bindings
                model_svc.save_bindings(
                    root,
                    [
                        ActionBinding(
                            transition_id="TR-CREATE",
                            method="POST",
                            path_template="/orders",
                            headers={"X-Client": "e2e-test"},
                            origin=BindingOrigin.USER_EXPLICIT,
                            approval_status=BindingApprovalStatus.APPROVED,
                        )
                    ],
                )

                # 6. Run verification against live loopback server
                run_record = ver_svc.run_verification(
                    root,
                    target_base_url=f"http://127.0.0.1:{port}",
                    allow_loopback=True,
                    run_name="run-001",
                )
                self.assertEqual(
                    run_record.status,
                    WorkflowStatus.COMPLETED,
                    msg=f"diagnostics={run_record.diagnostics}, stages={run_record.stage_summaries}",
                )
                self.assertTrue(run_record.model_approval_verified)
                self.assertIsNotNone(run_record.verification_report)
                assert run_record.verification_report is not None
                self.assertEqual(
                    run_record.verification_report.overall_verdict,
                    OracleVerdictKind.PASS,
                )
                self.assertEqual(
                    run_record.verification_report.requirement_results[0].verdict,
                    OracleVerdictKind.PASS,
                )

                # 7. Export JSON and Markdown reports
                json_path = rep_svc.export_run_json(root, "run-001")
                md_path, md_text = rep_svc.export_run_markdown(root, "run-001")
                self.assertTrue(json_path.exists())
                self.assertTrue(md_path.exists())
                self.assertIn("REQ-001", md_text)

                # 8. Doctor check
                doc = doc_svc.run_doctor(root, provider=_FakeProvider("{}"))
                self.assertTrue(doc.healthy)
                self.assertTrue(doc.project_valid)

                # 9. Modify candidate without re-approving -> verification must fail closed
                modified_model = replace(
                    cand.result.model,
                    entities=(
                        *cand.result.model.entities,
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
                model_svc.modify_candidate(
                    root,
                    "candidate_model",
                    modified_model,
                    modified_assessments=[
                        *cand.result.element_assessments,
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
                stale_run = ver_svc.run_verification(
                    root,
                    target_base_url=f"http://127.0.0.1:{port}",
                    allow_loopback=True,
                    run_name="run-002-stale",
                )
                self.assertFalse(stale_run.model_approval_verified)
                self.assertIsNone(stale_run.verification_report)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
