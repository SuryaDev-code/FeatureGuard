"""Unit and API tests for M29 step 2b part 1 (guided New check wizard steps 1-3)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

from fastapi.testclient import TestClient
import httpx
import json

from featureguard.dashboard import create_dashboard_app
from featureguard.llm.base import LLMResponse
from featureguard.project import ArtifactCategory, load_artifact, save_artifact
from featureguard.requirements.models import (
    AmbiguityFlag,
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.requirements.validator import compute_text_hashes
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    ProjectService,
    RequirementReviewService,
    ServiceExecutionError,
    serialize_spec,
)
from featureguard.services.requirement_service import _source_artifact_name


def _csrf(client: TestClient) -> dict[str, str]:
    token = client.get("/api/health").json()["csrf_token"]
    return {"X-SpecTrace-CSRF": token}


def _spec_with_ambiguity() -> tuple[ExpectedBehaviourSpec, str]:
    text = "REQ-001: GET /student returns 200."
    _, orig_hash, norm_hash = compute_text_hashes(text)
    span = SourceSpan(0, len(text), 1, 1, text)
    amb = AmbiguityFlag(
        code="STATUS_UNCLEAR",
        message="What status should /student return?",
        question_for_user="What status should /student return?",
    )
    spec = ExpectedBehaviourSpec(
        spec_id="spec-wiz-01",
        original_text_sha256=orig_hash,
        normalized_text_sha256=norm_hash,
        requirements=(
            AtomicRequirement(
                requirement_id="REQ-001",
                title="GET /student",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("GET /student", ProvenanceKind.EXPLICIT, span),
                expected_outcomes=(
                    ProvenancedClaim("returns 200", ProvenanceKind.UNSPECIFIED, span),
                ),
                constraints=(),
                invariants=(),
                source_span=span,
                status=RequirementStatus.NEEDS_CLARIFICATION,
                ambiguities=(amb,),
            ),
        ),
    )
    return spec, text


class TestDashboardWizardPart1(unittest.TestCase):
    def test_security_protections_on_wizard_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            ProjectService().create_project(proj, "WizDemo")
            app = create_dashboard_app(default_project_root=proj)
            client = TestClient(app)

            # Missing CSRF -> 403
            self.assertEqual(
                client.post("/api/wizard/requirements/analyze", json={"rules_text": "GET /a returns 200"}).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/api/wizard/requirements/spec/clarify",
                    json={"answers": [{"clarification_id": "AMB-1", "requirement_id": "REQ-001", "question": "q", "answer": "200", "resolved": True}]},
                ).status_code,
                403,
            )
            # Bad Host & Origin -> 403
            self.assertEqual(
                client.get("/api/wizard/models", headers={"host": "evil.example"}).status_code,
                403,
            )
            self.assertEqual(
                client.get("/api/wizard/checks/template/spec", headers={"origin": "https://evil.example"}).status_code,
                403,
            )
            # Unsafe path traversal -> 400
            self.assertEqual(
                client.get("/api/wizard/requirements/..%5Csecret/ambiguities").status_code,
                400,
            )
            self.assertEqual(
                client.get("/api/wizard/checks/template/..%5Csecret").status_code,
                400,
            )

    def test_wizard_models_preselects_installed_model_and_handles_offline(self) -> None:
        app = create_dashboard_app()
        client = TestClient(app)

        fake_resp = mock.MagicMock(status_code=200)
        fake_resp.json.return_value = {"models": [{"name": "phi4-mini:latest"}, {"name": "llama3.2:3b"}]}
        fake_client = mock.MagicMock()
        fake_client.__enter__.return_value.get.return_value = fake_resp
        with mock.patch("featureguard.dashboard.app.httpx.Client", return_value=fake_client):
            data = client.get("/api/wizard/models").json()
        self.assertTrue(data["available"])
        self.assertEqual(data["default_model"], "phi4-mini:latest")
        self.assertEqual(data["timeout_s"], 300)

        offline_client = mock.MagicMock()
        offline_client.__enter__.return_value.get.side_effect = httpx.ConnectError("refused")
        with mock.patch("featureguard.dashboard.app.httpx.Client", return_value=offline_client):
            data_off = client.get("/api/wizard/models").json()
        self.assertFalse(data_off["available"])
        self.assertIn("not running", data_off["error"].lower())

    def test_analyze_uses_300s_timeout_and_plain_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            ProjectService().create_project(proj, "WizAnalyze")
            req_svc = mock.MagicMock(spec=RequirementReviewService)
            req_svc.analyze_requirements.side_effect = ServiceExecutionError("Request timed out after 300s")
            app = create_dashboard_app(default_project_root=proj, requirement_service=req_svc)
            client = TestClient(app)
            hdr = _csrf(client)

            res = client.post(
                "/api/wizard/requirements/analyze",
                json={"rules_text": "GET /student returns 200.", "model": "phi4-mini:latest"},
                headers=hdr,
            )
            self.assertEqual(res.status_code, 502)
            self.assertIn("too long", res.json()["detail"].lower())
            # Ensure provider received timeout_s=300.0
            passed_provider = req_svc.analyze_requirements.call_args.args[2]
            self.assertEqual(passed_provider._config.timeout_s, 300.0)
            self.assertEqual(passed_provider._config.model, "phi4-mini:latest")

    def test_clarify_saves_new_spec_without_overwriting_original(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            ProjectService().create_project(proj, "WizClarify")
            spec, orig_text = _spec_with_ambiguity()
            save_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                _source_artifact_name("orig_rules"),
                {
                    "original_text": orig_text,
                    "original_text_sha256": spec.original_text_sha256,
                    "normalized_text_sha256": spec.normalized_text_sha256,
                },
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            save_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                "orig_rules",
                serialize_spec(spec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            app = create_dashboard_app(default_project_root=proj)
            client = TestClient(app)
            hdr = _csrf(client)

            # Read real clarification_id from list_open_ambiguities
            ambs = client.get("/api/wizard/requirements/orig_rules/ambiguities").json()["ambiguities"]
            self.assertEqual(len(ambs), 1)
            real_cid = ambs[0]["clarification_id"]

            # Unresolved item must not be applied
            res_unres = client.post(
                "/api/wizard/requirements/orig_rules/clarify",
                json={
                    "answers": [
                        {
                            "clarification_id": real_cid,
                            "requirement_id": "REQ-001",
                            "question": "What status should /student return?",
                            "answer": "returns 200",
                            "target_field": "expected_outcomes",
                            "resolved": False,
                        }
                    ]
                },
                headers=hdr,
            )
            self.assertEqual(res_unres.status_code, 400)

            # Resolved item saves to a NEW artifact name, leaving orig_rules untouched
            res_ok = client.post(
                "/api/wizard/requirements/orig_rules/clarify",
                json={
                    "answers": [
                        {
                            "clarification_id": real_cid,
                            "requirement_id": "REQ-001",
                            "question": "What status should /student return?",
                            "answer": "returns 200",
                            "target_field": "expected_outcomes",
                            "resolved": True,
                        }
                    ]
                },
                headers=hdr,
            )
            self.assertEqual(res_ok.status_code, 200, res_ok.text)
            body = res_ok.json()
            self.assertNotEqual(body["spec_name"], "orig_rules")
            self.assertEqual(body["source_spec_name"], "orig_rules")
            self.assertEqual(body["ambiguity_count"], 0)

            # Original spec is completely unchanged (still has 1 ambiguity)
            orig_loaded = load_artifact(
                proj, ArtifactCategory.REQUIREMENTS, "orig_rules", expected_schema_version=DOMAIN_SERIALIZATION_VERSION
            )
            self.assertEqual(orig_loaded["requirements"][0]["status"], "needs_clarification")
            # New clarified spec and its _source copy both exist
            new_loaded = load_artifact(
                proj, ArtifactCategory.REQUIREMENTS, body["spec_name"], expected_schema_version=DOMAIN_SERIALIZATION_VERSION
            )
            self.assertEqual(new_loaded["requirements"][0]["status"], "clear")
            new_src = load_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                _source_artifact_name(body["spec_name"]),
                expected_schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            self.assertEqual(new_src["original_text"], orig_text)

            # Template endpoint returns expected_status=None and suggested_status as hint
            tpl_res = client.get(f"/api/wizard/checks/template/{body['spec_name']}")
            self.assertEqual(tpl_res.status_code, 200)
            entry = tpl_res.json()["checks"][0]
            self.assertTrue(entry["checkable"])
            self.assertIsNone(entry["expected_status"])
            self.assertEqual(entry["suggested_status"], 200)

    def test_clarify_two_rounds_keeps_unique_ids_and_both_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            ProjectService().create_project(proj, "WizTwoRounds")
            text = "REQ-001: GET /student returns 200."
            _, orig_h, norm_h = compute_text_hashes(text)
            span = SourceSpan(0, len(text), 1, 1, text)
            spec = ExpectedBehaviourSpec(
                spec_id="spec-wiz-02",
                original_text_sha256=orig_h,
                normalized_text_sha256=norm_h,
                requirements=(
                    AtomicRequirement(
                        requirement_id="REQ-001",
                        title="GET /student",
                        actor=None,
                        preconditions=(),
                        action=ProvenancedClaim("GET /student", ProvenanceKind.EXPLICIT, span),
                        expected_outcomes=(
                            ProvenancedClaim("returns 200", ProvenanceKind.UNSPECIFIED, span),
                        ),
                        constraints=(),
                        invariants=(),
                        source_span=span,
                        status=RequirementStatus.NEEDS_CLARIFICATION,
                        ambiguities=(
                            AmbiguityFlag(
                                code="STATUS_UNCLEAR",
                                message="What status?",
                                question_for_user="What status should /student return?",
                            ),
                            AmbiguityFlag(
                                code="PRECOND_UNCLEAR",
                                message="Any login?",
                                question_for_user="Is a login required?",
                            ),
                        ),
                    ),
                ),
            )
            save_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                _source_artifact_name("two_amb"),
                {
                    "original_text": text,
                    "original_text_sha256": orig_h,
                    "normalized_text_sha256": norm_h,
                },
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            save_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                "two_amb",
                serialize_spec(spec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            app = create_dashboard_app(default_project_root=proj)
            client = TestClient(app)
            hdr = _csrf(client)

            # Round 1: answer only the first ambiguity
            ambs1 = client.get("/api/wizard/requirements/two_amb/ambiguities").json()["ambiguities"]
            self.assertEqual(len(ambs1), 2)
            r1 = client.post(
                "/api/wizard/requirements/two_amb/clarify",
                json={
                    "answers": [
                        {
                            "clarification_id": ambs1[0]["clarification_id"],
                            "requirement_id": ambs1[0]["requirement_id"],
                            "question": ambs1[0]["question_for_user"],
                            "answer": "returns 200",
                            "target_field": "expected_outcomes",
                            "resolved": True,
                        }
                    ]
                },
                headers=hdr,
            )
            self.assertEqual(r1.status_code, 200, r1.text)
            spec_after_r1 = r1.json()["spec_name"]

            # Round 2: answer the remaining ambiguity
            ambs2 = client.get(f"/api/wizard/requirements/{spec_after_r1}/ambiguities").json()["ambiguities"]
            self.assertEqual(len(ambs2), 1)
            r2 = client.post(
                f"/api/wizard/requirements/{spec_after_r1}/clarify",
                json={
                    "answers": [
                        {
                            "clarification_id": ambs2[0]["clarification_id"],
                            "requirement_id": ambs2[0]["requirement_id"],
                            "question": ambs2[0]["question_for_user"],
                            "answer": "No other conditions apply",
                            "target_field": "preconditions",
                            "resolved": True,
                        }
                    ]
                },
                headers=hdr,
            )
            self.assertEqual(r2.status_code, 200, r2.text)
            spec_after_r2 = r2.json()["spec_name"]

            loaded = load_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                spec_after_r2,
                expected_schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            applied = loaded["clarifications_applied"]
            self.assertEqual(len(applied), 2)
            ids = [c["clarification_id"] for c in applied]
            self.assertEqual(len(set(ids)), 2)

    def test_runs_sorted_newest_first_and_unfinished_marked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            ProjectService().create_project(proj, "WizOrder")
            ver_svc = mock.MagicMock()
            ver_svc.list_runs.return_value = [
                types.SimpleNamespace(name="old_fin"),
                types.SimpleNamespace(name="new_unfin"),
            ]
            old_fin = types.SimpleNamespace(
                workflow_id="old_fin",
                spec_id="spec-1",
                status=types.SimpleNamespace(value="completed"),
                recorded_at=datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc),
                assertion_meta_ref=None,
                verification_report=types.SimpleNamespace(
                    overall_verdict=types.SimpleNamespace(value="pass"),
                    requirement_results=[
                        types.SimpleNamespace(
                            verdict=types.SimpleNamespace(value="pass"),
                            implementation_status=types.SimpleNamespace(value="implemented"),
                        )
                    ],
                    global_invariant_results=[],
                ),
            )
            new_unfin = types.SimpleNamespace(
                workflow_id="new_unfin",
                spec_id="spec-1",
                status=types.SimpleNamespace(value="blocked_unapproved_bindings"),
                recorded_at=datetime(2026, 12, 30, 10, 0, tzinfo=timezone.utc),
                assertion_meta_ref=None,
                verification_report=None,
            )
            ver_svc.load_run.side_effect = lambda _root, name: old_fin if name == "old_fin" else new_unfin

            app = create_dashboard_app(default_project_root=proj, verification_service=ver_svc)
            client = TestClient(app)

            runs = client.get("/api/runs").json()["runs"]
            self.assertEqual([r["run_id"] for r in runs], ["new_unfin", "old_fin"])
            self.assertFalse(runs[0]["is_finished"])
            self.assertEqual(runs[0]["overall_verdict"], "unfinished")
            self.assertTrue(runs[1]["is_finished"])
            self.assertEqual(runs[1]["overall_verdict"], "pass")

            ov_runs = client.get("/api/overview").json()["recent_runs"]
            self.assertEqual([r["run_id"] for r in ov_runs], ["new_unfin", "old_fin"])

    def test_real_service_full_wizard_flow_analyze_to_template(self) -> None:
        rules_text = "REQ-001: GET /student returns 200."
        llm_json = json.dumps(
            {
                "requirements": [
                    {
                        "title": "GET /student returns 200",
                        "excerpt": "REQ-001: GET /student returns 200.",
                        "actor": None,
                        "preconditions": [],
                        "action": {
                            "text": "GET /student",
                            "excerpt": "GET /student",
                            "provenance": "explicit",
                        },
                        "expected_outcomes": [
                            {
                                "text": "returns 200",
                                "excerpt": "returns 200",
                                "provenance": "explicit",
                            }
                        ],
                        "constraints": [],
                        "invariants": [],
                        "status": "needs_clarification",
                        "ambiguities": [
                            {
                                "code": "PRECOND_UNCLEAR",
                                "message": "Any login needed?",
                                "question_for_user": "Is a login required for GET /student?",
                            }
                        ],
                    }
                ],
                "global_invariants": [],
            }
        )
        fake_llm_resp = LLMResponse(
            raw_text=llm_json,
            provider="ollama",
            model="fake-model",
            latency_ms=12.0,
        )

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            ProjectService().create_project(proj, "WizRealFlow")
            app = create_dashboard_app(default_project_root=proj)
            client = TestClient(app, raise_server_exceptions=False)
            hdr = _csrf(client)

            with mock.patch("featureguard.llm.ollama.OllamaProvider.generate", return_value=fake_llm_resp):
                r_an = client.post(
                    "/api/wizard/requirements/analyze",
                    json={"rules_text": rules_text, "model": "fake-model"},
                    headers=hdr,
                )
            self.assertEqual(r_an.status_code, 200, r_an.text)
            an = r_an.json()
            self.assertTrue(an["spec_id"])
            self.assertEqual(an["requirement_count"], 1)
            self.assertEqual(an["ambiguity_count"], 1)
            spec1 = an["spec_name"]

            r_amb = client.get(f"/api/wizard/requirements/{spec1}/ambiguities")
            self.assertEqual(r_amb.status_code, 200, r_amb.text)
            ambs = r_amb.json()["ambiguities"]
            self.assertEqual(len(ambs), 1)

            r_cl = client.post(
                f"/api/wizard/requirements/{spec1}/clarify",
                json={
                    "answers": [
                        {
                            "clarification_id": ambs[0]["clarification_id"],
                            "requirement_id": ambs[0]["requirement_id"],
                            "question": ambs[0]["question_for_user"],
                            "answer": "No other conditions apply",
                            "target_field": "preconditions",
                            "resolved": True,
                        }
                    ]
                },
                headers=hdr,
            )
            self.assertEqual(r_cl.status_code, 200, r_cl.text)
            spec2 = r_cl.json()["spec_name"]

            r_tpl = client.get(f"/api/wizard/checks/template/{spec2}")
            self.assertEqual(r_tpl.status_code, 200, r_tpl.text)
            entry = r_tpl.json()["checks"][0]
            self.assertTrue(entry["checkable"])
            self.assertIsNone(entry["expected_status"])
            self.assertEqual(entry["suggested_status"], 200)

    def test_analyze_empty_rules_returns_plain_message(self) -> None:
        empty_json = json.dumps({"requirements": [], "global_invariants": []})
        fake_llm_resp = LLMResponse(
            raw_text=empty_json,
            provider="ollama",
            model="fake-model",
            latency_ms=5.0,
        )
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            ProjectService().create_project(proj, "WizEmpty")
            app = create_dashboard_app(default_project_root=proj)
            client = TestClient(app, raise_server_exceptions=False)
            hdr = _csrf(client)

            with mock.patch("featureguard.llm.ollama.OllamaProvider.generate", return_value=fake_llm_resp):
                res = client.post(
                    "/api/wizard/requirements/analyze",
                    json={"rules_text": "what are the things it can do", "model": "fake-model"},
                    headers=hdr,
                )
            self.assertEqual(res.status_code, 400, res.text)
            self.assertIn("couldn't find a rule in that", res.json()["detail"].lower())

    def test_unexpected_wizard_error_returns_plain_500_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            ProjectService().create_project(proj, "Wiz500")
            req_svc = mock.MagicMock(spec=RequirementReviewService)
            req_svc.analyze_requirements.side_effect = RuntimeError("internal boom detail")
            app = create_dashboard_app(default_project_root=proj, requirement_service=req_svc)
            client = TestClient(app, raise_server_exceptions=False)
            hdr = _csrf(client)

            res = client.post(
                "/api/wizard/requirements/analyze",
                json={"rules_text": "GET /student returns 200.", "model": "fake-model"},
                headers=hdr,
            )
            self.assertEqual(res.status_code, 500)
            detail = res.json()["detail"]
            self.assertNotIn("Traceback", detail)
            self.assertNotIn("internal boom detail", detail)
            self.assertTrue(len(detail) > 10)


if __name__ == "__main__":
    unittest.main()
