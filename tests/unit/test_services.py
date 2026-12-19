"""Unit tests for M8.2 Application Service Layer."""

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.explainer.models import (
    ExplanationMetadata,
    ExplanationResult,
    RequirementExplanation,
    VerificationExplanation,
)
from featureguard.llm.base import LLMRequest, LLMResponse, ProviderHealthResult
from featureguard.oracle.models import (
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.orchestrator import WorkflowStatus
from featureguard.project import ArtifactCategory
from featureguard.requirements import (
    AmbiguityFlag,
    AtomicRequirement,
    ClarificationInput,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
    compute_text_hashes,
)
from featureguard.services import (
    ApprovalServiceResult,
    CandidateModelServiceResult,
    DoctorService,
    ModelReviewService,
    ProjectService,
    ReportService,
    RequirementReviewService,
    RunRecord,
    ServiceApprovalError,
    ServiceNotFoundError,
    ServiceSerializationError,
    ServiceValidationError,
    VerificationService,
    deserialize_action_bindings,
    deserialize_approval_record,
    deserialize_enrichment_result,
    deserialize_run_record,
    deserialize_spec,
    serialize_action_bindings,
    serialize_approval_record,
    serialize_enrichment_result,
    serialize_run_record,
    serialize_spec,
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


def _make_sample_spec() -> tuple[ExpectedBehaviourSpec, str]:
    text = (
        "A customer can create an order in draft status.\n"
        "A customer can cancel a draft order.\n"
    )
    normalized, orig_hash, norm_hash = compute_text_hashes(text)

    def span_for(excerpt: str) -> SourceSpan:
        start = normalized.index(excerpt)
        end = start + len(excerpt)
        line_start = normalized[:start].count("\n") + 1
        line_end = line_start + normalized[start : end - 1].count("\n")
        return SourceSpan(
            char_start=start,
            char_end=end,
            line_start=line_start,
            line_end=line_end,
            excerpt=excerpt,
        )

    req1 = AtomicRequirement(
        requirement_id="REQ-001",
        title="Create order",
        source_span=span_for("A customer can create an order in draft status."),
        actor=ProvenancedClaim(
            "A customer",
            ProvenanceKind.EXPLICIT,
            source_span=span_for("A customer can create"),
        ),
        preconditions=(),
        action=ProvenancedClaim(
            "create an order",
            ProvenanceKind.EXPLICIT,
            source_span=span_for("create an order"),
        ),
        expected_outcomes=(
            ProvenancedClaim(
                "order is in draft status",
                ProvenanceKind.EXPLICIT,
                source_span=span_for("in draft status"),
            ),
        ),
        constraints=(),
        invariants=(),
        status=RequirementStatus.NEEDS_CLARIFICATION,
        ambiguities=(
            AmbiguityFlag(
                code="AMB-001",
                message="Currency is unspecified.",
                question_for_user="Which currency is used for orders?",
            ),
        ),
    )
    spec = ExpectedBehaviourSpec(
        spec_id="SPEC-001",
        original_text_sha256=orig_hash,
        normalized_text_sha256=norm_hash,
        requirements=(req1,),
        global_invariants=(),
        clarification_questions=("Which currency is used for orders?",),
        clarifications_applied=(),
    )
    return spec, text


def _valid_enrichment_json() -> str:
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
                    "support_explanation": "Primary domain entity.",
                }
            ],
            "variables": [
                {
                    "var_id": "order.status",
                    "entity_name": "Order",
                    "name": "status",
                    "var_type": "enum",
                    "allowed_values": ["DRAFT", "CANCELLED"],
                    "source_claims": [
                        {
                            "requirement_id": "REQ-001",
                            "claim_ref": "expected_outcomes[0]",
                            "provenance": "explicit",
                        }
                    ],
                    "support_explanation": "Status from REQ-001.",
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
                                "claim_ref": "action",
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
                    "support_explanation": "Order creation transition.",
                }
            ],
            "invariants": [],
        }
    )


def _valid_extraction_json() -> str:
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
                            "message": "Currency is unspecified.",
                            "question_for_user": "Which currency is used for orders?",
                        }
                    ],
                }
            ]
        }
    )


class _FakeLLMProvider:
    def __init__(
        self,
        content: str,
        *,
        healthy: bool = True,
        server_reachable: bool | None = None,
        model_available: bool | None = None,
    ) -> None:
        self._content = content
        self._healthy = healthy
        self._server_reachable = healthy if server_reachable is None else server_reachable
        self._model_available = healthy if model_available is None else model_available

    def generate(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(
            raw_text=self._content,
            model="fake-model",
            provider="fake",
            latency_ms=1.0,
        )

    def check_health(self) -> ProviderHealthResult:
        return ProviderHealthResult(
            provider="fake",
            model="fake-model",
            server_reachable=self._server_reachable,
            model_available=self._model_available,
        )


class TestServicesUnit(unittest.TestCase):
    def test_serialization_roundtrip_and_strict_rejection(self) -> None:
        spec, _ = _make_sample_spec()
        payload = serialize_spec(spec)
        restored = deserialize_spec(payload)
        self.assertEqual(restored, spec)

        tampered = dict(payload)
        tampered["unexpected_field"] = "bad"
        with self.assertRaises(ServiceSerializationError):
            deserialize_spec(tampered)

    def test_action_bindings_reject_plaintext_sensitive_headers(self) -> None:
        bad_binding = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer super-secret-token"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        )
        with self.assertRaises(ServiceSerializationError):
            serialize_action_bindings({"TR-CREATE": bad_binding})

        good_binding = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{api_token}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        )
        serialized = serialize_action_bindings({"TR-CREATE": good_binding})
        restored = deserialize_action_bindings(serialized)
        self.assertEqual(len(restored), 1)
        self.assertEqual(restored["TR-CREATE"].headers["Authorization"], "Bearer {{api_token}}")

    def test_project_service_lifecycle(self) -> None:
        svc = ProjectService()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            handle = svc.create_project(root, "Demo Project")
            self.assertEqual(handle.metadata.project_name, "Demo Project")
            opened = svc.open_project(root)
            self.assertEqual(opened.metadata.project_id, handle.metadata.project_id)
            info = svc.get_project_info(root)
            self.assertEqual(info.project_id, handle.metadata.project_id)
            val = svc.validate_project(root)
            self.assertTrue(val.is_valid)

            with self.assertRaises(ServiceNotFoundError):
                svc.open_project(Path(tmp) / "missing")

    def test_requirement_service_analyze_tamper_and_clarify(self) -> None:
        proj_svc = ProjectService()
        req_svc = RequirementReviewService()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            proj_svc.create_project(root, "ReqProj")
            text = "A customer can create an order in draft status."
            provider = _FakeLLMProvider(_valid_extraction_json())

            res = req_svc.analyze_requirements(root, text, provider)
            self.assertTrue(res.clarification_needed)
            self.assertEqual(res.unresolved_requirement_ids, ("REQ-001",))

            ambiguities = req_svc.list_open_ambiguities(root)
            self.assertEqual(len(ambiguities), 1)
            self.assertEqual(ambiguities[0]["code"], "AMB-001")

            clar_res = req_svc.apply_clarifications(
                root,
                [
                    ClarificationInput(
                        clarification_id="CLR-001",
                        requirement_id="REQ-001",
                        question="Which currency is used for orders?",
                        answer="Orders use USD.",
                        target_field="constraints",
                    )
                ],
                output_spec_name="spec_clarified",
            )
            self.assertFalse(clar_res.clarification_needed)
            self.assertEqual(len(clar_res.spec.clarifications_applied), 1)

            # Tamper with persisted spec hash and ensure load_spec rejects it
            spec_path = root / ArtifactCategory.REQUIREMENTS.value / "spec.json"
            raw = json.loads(spec_path.read_text(encoding="utf-8"))
            raw["payload"]["original_text_sha256"] = "0" * 64
            spec_path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(ServiceValidationError):
                req_svc.load_spec(root, "spec")

            with self.assertRaises(ServiceValidationError):
                req_svc.analyze_requirements(root, "   ", provider)

    def test_model_service_enrich_modify_approve_and_stale_detection(self) -> None:
        proj_svc = ProjectService()
        req_svc = RequirementReviewService()
        model_svc = ModelReviewService(req_svc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            proj_svc.create_project(root, "ModelProj")
            spec, text = _make_sample_spec()
            req_svc.save_spec(root, spec, original_text=text)

            skel = model_svc.build_deterministic_model(root)
            self.assertIsNotNone(skel.model)

            provider = _FakeLLMProvider(_valid_enrichment_json())
            cand_res = model_svc.enrich_model(root, provider)
            self.assertIsInstance(cand_res, CandidateModelServiceResult)
            self.assertEqual(cand_res.result.candidate_version, 1)

            # Round-trip enrichment serialization
            restored_cand = deserialize_enrichment_result(
                serialize_enrichment_result(cand_res.result)
            )
            self.assertEqual(restored_cand.candidate_id, cand_res.result.candidate_id)

            reviewed = [
                replace(a, semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED)
                for a in cand_res.result.element_assessments
            ]
            approval_res = model_svc.approve_candidate(
                root,
                "candidate_model",
                reviewer_id="alice",
                reviewed_assessments=reviewed,
                notes="Looks good.",
            )
            self.assertIsInstance(approval_res, ApprovalServiceResult)
            self.assertTrue(approval_res.verification.is_valid)
            restored_app = deserialize_approval_record(
                serialize_approval_record(approval_res.record)
            )
            self.assertEqual(restored_app.approval_fingerprint, approval_res.record.approval_fingerprint)

            # Modify candidate -> old approval becomes stale
            modified_model = replace(
                cand_res.result.model,
                entities=(
                    *cand_res.result.model.entities,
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
            mod_res = model_svc.modify_candidate(
                root,
                "candidate_model",
                modified_model,
                modified_assessments=[
                    *cand_res.result.element_assessments,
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
                        support_explanation="Confirmed customer entity.",
                    ),
                ],
                overwrite=True,
            )
            self.assertEqual(mod_res.result.candidate_version, 2)
            stale_check = model_svc.verify_approval(root, "candidate_model", "approval")
            self.assertFalse(stale_check.is_valid)

            with self.assertRaises(ServiceApprovalError):
                model_svc.approve_candidate(
                    root,
                    "candidate_model",
                    reviewer_id="   ",
                    overwrite=True,
                )

    def test_verification_service_fails_closed_on_missing_or_stale_approval(self) -> None:
        proj_svc = ProjectService()
        req_svc = RequirementReviewService()
        model_svc = ModelReviewService(req_svc)
        ver_svc = VerificationService(req_svc, model_svc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            proj_svc.create_project(root, "VerProj")
            spec, text = _make_sample_spec()
            req_svc.save_spec(root, spec, original_text=text)
            model_svc.enrich_model(root, _FakeLLMProvider(_valid_enrichment_json()))

            with self.assertRaises(ServiceNotFoundError):
                ver_svc.run_verification(root)

    def test_report_service_sanitized_markdown_and_json_export(self) -> None:
        proj_svc = ProjectService()
        rep_svc = ReportService()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            proj_svc.create_project(root, "RepProj")
            report = VerificationReport(
                report_id="RPT-1",
                spec_id="SPEC-001",
                original_text_sha256="a" * 64,
                normalized_text_sha256="b" * 64,
                run_id="WF-1",
                requirement_results=(
                    RequirementVerificationResult(
                        requirement_id="REQ-001",
                        title="Create order",
                        spec_status=RequirementStatus.CLEAR,
                        verdict=OracleVerdictKind.PASS,
                        implementation_status=ImplementationStatus.IMPLEMENTED,
                        authoritative_claim_count=1,
                        non_authoritative_claim_count=0,
                    ),
                ),
                global_invariant_results=(),
                overall_verdict=OracleVerdictKind.PASS,
                counts_by_verdict={OracleVerdictKind.PASS.value: 1},
            )
            explanation = ExplanationResult(
                succeeded=True,
                explanation=VerificationExplanation(
                    workflow_id="WF-1",
                    overall_verdict=OracleVerdictKind.PASS,
                    summary="Order creation `passed`.\x00",
                    requirement_explanations=(
                        RequirementExplanation(
                            requirement_id="REQ-001",
                            reported_status=ImplementationStatus.IMPLEMENTED,
                            explanation="Observed 201 status.",
                            supporting_evidence_refs=("REQ-001:step-1",),
                        ),
                    ),
                    recommended_investigations=("Inspect `logs`.",),
                ),
                metadata=ExplanationMetadata(
                    prompt_version="1.0",
                    schema_version="1.0",
                    provider="fake",
                    model="fake-model",
                    repair_attempts_used=0,
                    input_truncated=False,
                ),
                diagnostic_code="EXPLANATION_SUCCEEDED",
                message="ok",
            )
            run_record = RunRecord(
                workflow_id="WF-1",
                project_id="demo-proj",
                status=WorkflowStatus.COMPLETED,
                spec_id="SPEC-001",
                model_approval_verified=True,
                verification_report=report,
                explanation_requested=True,
                explanation_result=explanation,
            )
            from featureguard.project import save_artifact

            save_artifact(
                root,
                ArtifactCategory.RUNS,
                "WF-1",
                serialize_run_record(run_record),
                overwrite=True,
            )
            restored = deserialize_run_record(serialize_run_record(run_record))
            self.assertEqual(restored.workflow_id, "WF-1")
            self.assertIsNotNone(restored.explanation_result)

            json_path = rep_svc.export_run_json(root, "WF-1")
            self.assertTrue(json_path.exists())

            md_path, md_text = rep_svc.export_run_markdown(root, "WF-1")
            self.assertTrue(md_path.exists())
            self.assertIn("AUTHORITATIVE VERIFICATION RESULTS", md_text)
            self.assertIn("AI-GENERATED EXPLANATION (Non-Authoritative)", md_text)
            self.assertNotIn("\x00", md_text)

            with self.assertRaises(ServiceValidationError):
                rep_svc.export_run_markdown(root, "WF-1", report_name="../evil")

    def test_doctor_service_reports_healthy_and_unhealthy_without_secrets(self) -> None:
        proj_svc = ProjectService()
        doc_svc = DoctorService()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            proj_svc.create_project(root, "DocProj")

            healthy_doc = doc_svc.run_doctor(
                root,
                provider=_FakeLLMProvider("{}", healthy=True),
                env={"FEATUREGUARD_API_KEY": "TOP-SECRET-KEY"},
            )
            self.assertTrue(healthy_doc.healthy)
            self.assertTrue(healthy_doc.project_valid)
            serialized_checks = " ".join(c.detail for c in healthy_doc.checks)
            self.assertNotIn("TOP-SECRET-KEY", serialized_checks)

            unhealthy_doc = doc_svc.run_doctor(
                root,
                provider=_FakeLLMProvider("{}", healthy=False),
            )
            self.assertFalse(unhealthy_doc.healthy)
            unreachable_detail = next(
                c.detail for c in unhealthy_doc.checks if c.name == "llm_provider"
            )
            self.assertIn("ollama serve", unreachable_detail)

            missing_model_doc = doc_svc.run_doctor(
                root,
                provider=_FakeLLMProvider(
                    "{}",
                    server_reachable=True,
                    model_available=False,
                ),
            )
            self.assertFalse(missing_model_doc.healthy)
            missing_detail = next(
                c.detail for c in missing_model_doc.checks if c.name == "llm_provider"
            )
            self.assertIn("fake-model", missing_detail)
            self.assertIn("ollama pull fake-model", missing_detail)


if __name__ == "__main__":
    unittest.main()
