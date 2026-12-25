"""Unit tests for the SpecTrace local dashboard foundation & Code Intelligence (ESC-1.3 / ESC-1.3B)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from featureguard.dashboard import create_dashboard_app
from featureguard.orchestrator import WorkflowStatus
from featureguard.project import ArtifactCategory, save_artifact
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    RunRecord,
    serialize_run_record,
    serialize_spec,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_COMPLETE_APP = _REPO_ROOT / "examples" / "student_management" / "complete" / "app"


def _sample_spec() -> ExpectedBehaviourSpec:
    text = "An authenticated user can create a student."
    span = SourceSpan(0, len(text), 1, 1, text)
    return ExpectedBehaviourSpec(
        spec_id="SPEC-DASH-01",
        original_text_sha256="a" * 64,
        normalized_text_sha256="b" * 64,
        requirements=(
            AtomicRequirement(
                requirement_id="REQ-001",
                title="Create student",
                actor=ProvenancedClaim("user", ProvenanceKind.EXPLICIT, span),
                preconditions=(),
                action=ProvenancedClaim("create a student", ProvenanceKind.EXPLICIT, span),
                expected_outcomes=(
                    ProvenancedClaim("student created", ProvenanceKind.EXPLICIT, span),
                ),
                constraints=(),
                invariants=(),
                source_span=span,
                status=RequirementStatus.CLEAR,
            ),
        ),
    )


def _csrf(client: TestClient) -> dict[str, str]:
    token = client.get("/api/health").json()["csrf_token"]
    return {"X-SpecTrace-CSRF": token}


class TestDashboardFoundation(unittest.TestCase):
    def test_shell_static_security_csrf_and_empty_overview(self) -> None:
        app = create_dashboard_app()
        client = TestClient(app)

        res = client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("SpecTrace", res.text)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")

        self.assertEqual(client.get("/static/styles.css").status_code, 200)
        self.assertEqual(client.get("/static/app.js").status_code, 200)
        self.assertEqual(client.get("/static/../app.py").status_code, 404)
        self.assertEqual(client.get("/static/secret.txt").status_code, 404)

        health = client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.headers.get("cache-control"), "no-store")
        self.assertEqual(health.json()["product"], "SpecTrace")
        self.assertEqual(health.json()["mode"], "local_loopback_only")
        self.assertTrue(health.json()["csrf_token"])

        ov = client.get("/api/overview")
        self.assertEqual(ov.status_code, 200)
        self.assertFalse(ov.json()["project_selected"])
        self.assertEqual(ov.json()["recent_runs"], [])

        # Non-loopback host & origin rejected
        self.assertEqual(
            client.get("/api/health", headers={"host": "evil.example.com"}).status_code,
            403,
        )
        self.assertEqual(
            client.get("/api/health", headers={"origin": "https://evil.example.com"}).status_code,
            403,
        )

        # Missing or wrong CSRF token rejected on POST
        self.assertEqual(
            client.post("/api/projects/open", json={"path": "C:/nope"}).status_code,
            403,
        )
        self.assertEqual(
            client.post(
                "/api/projects/open",
                json={"path": "C:/nope"},
                headers={"X-SpecTrace-CSRF": "wrong"},
            ).status_code,
            403,
        )

    def test_project_create_open_overview_and_requirements(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj_dir = Path(tmp) / "demo_proj"
            app = create_dashboard_app()
            client = TestClient(app)
            hdr = _csrf(client)

            created = client.post(
                "/api/projects/create",
                json={"name": "DashDemo", "path": str(proj_dir)},
                headers=hdr,
            )
            self.assertEqual(created.status_code, 200)
            self.assertEqual(created.json()["project_name"], "DashDemo")

            spec = _sample_spec()
            save_artifact(
                proj_dir,
                ArtifactCategory.REQUIREMENTS,
                "spec_main",
                serialize_spec(spec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            record = RunRecord(
                workflow_id="wf_dash_01",
                project_id=created.json()["project_id"],
                status=WorkflowStatus.COMPLETED,
                spec_id=spec.spec_id,
                verification_report=None,
            )
            save_artifact(
                proj_dir,
                ArtifactCategory.RUNS,
                "run_dash_01",
                serialize_run_record(record),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            ov = client.get("/api/overview")
            self.assertEqual(ov.status_code, 200)
            self.assertTrue(ov.json()["project_selected"])
            self.assertEqual(ov.json()["counts"]["specs"], 1)
            self.assertEqual(ov.json()["counts"]["runs"], 1)
            self.assertEqual(ov.json()["recent_runs"][0]["run_id"], "run_dash_01")

            reqs = client.get("/api/requirements")
            self.assertEqual(reqs.status_code, 200)
            self.assertEqual([s["name"] for s in reqs.json()["specs"]], ["spec_main"])

            detail = client.get("/api/requirements/spec_main")
            self.assertEqual(detail.status_code, 200)
            self.assertEqual(detail.json()["spec_id"], "SPEC-DASH-01")
            self.assertEqual(detail.json()["requirements"][0]["requirement_id"], "REQ-001")

            bad_open = client.post(
                "/api/projects/open",
                json={"path": str(Path(tmp) / "missing")},
                headers=hdr,
            )
            self.assertIn(bad_open.status_code, (400, 404))

    def test_code_intel_m5_m10_and_source_allowlist(self) -> None:
        app = create_dashboard_app(
            allowed_source_roots={"student_complete": _COMPLETE_APP},
        )
        client = TestClient(app)
        hdr = _csrf(client)

        # Sources list hides raw server filesystem path
        sources = client.get("/api/code-intel/sources")
        self.assertEqual(sources.status_code, 200)
        self.assertEqual(sources.json()["sources"], [{"source_id": "student_complete", "label": "app"}])
        self.assertNotIn(str(_COMPLETE_APP), sources.text)

        # Arbitrary path / unknown source_id rejected
        bad = client.post(
            "/api/code-intel/inspect",
            json={"source_id": str(_COMPLETE_APP)},
            headers=hdr,
        )
        self.assertEqual(bad.status_code, 404)

        # M5 static inspection
        m5 = client.post(
            "/api/code-intel/inspect",
            json={"source_id": "student_complete"},
            headers=hdr,
        )
        self.assertEqual(m5.status_code, 200)
        m5_data = m5.json()
        self.assertTrue(m5_data["advisory"])
        self.assertFalse(m5_data["authoritative_for_verdicts"])
        self.assertEqual(m5_data["counts"]["files"], 4)
        self.assertEqual(m5_data["counts"]["symbols"], 27)
        self.assertEqual(m5_data["counts"]["schemas"], 7)
        self.assertEqual(m5_data["counts"]["routes"], 0)

        # M10 deep analysis
        m10 = client.post(
            "/api/code-intel/deep",
            json={"source_id": "student_complete"},
            headers=hdr,
        )
        self.assertEqual(m10.status_code, 200)
        m10_data = m10.json()
        self.assertTrue(m10_data["advisory"])
        self.assertFalse(m10_data["authoritative_for_verdicts"])
        self.assertEqual(m10_data["counts"]["modules"], 4)
        self.assertEqual(m10_data["counts"]["routes"], 7)
        self.assertIn("complete", m10_data)
        self.assertIn("truncated", m10_data)

    def test_verification_options_explicit_confirm_and_m4_results(self) -> None:
        from featureguard.oracle.models import (
            AssertionResult,
            EvidenceCitation,
            ImplementationStatus,
            OracleVerdictKind,
            RequirementVerificationResult,
            VerificationReport,
        )

        with tempfile.TemporaryDirectory() as tmp:
            proj_dir = Path(tmp) / "ver_proj"
            spec = _sample_spec()
            report = VerificationReport(
                report_id="rep-dash-01",
                spec_id=spec.spec_id,
                original_text_sha256=spec.original_text_sha256,
                normalized_text_sha256=spec.normalized_text_sha256,
                run_id="run_m4_01",
                requirement_results=(
                    RequirementVerificationResult(
                        requirement_id="REQ-001",
                        title="Create student",
                        spec_status=RequirementStatus.CLEAR,
                        verdict=OracleVerdictKind.FAIL,
                        implementation_status=ImplementationStatus.PARTIALLY_IMPLEMENTED,
                        authoritative_claim_count=2,
                        non_authoritative_claim_count=0,
                        target_assertion_results=(
                            AssertionResult(
                                assertion_id="A-1",
                                claim_ref="expected_outcomes[0]",
                                verdict=OracleVerdictKind.FAIL,
                                reason="Observed 201, expected 422.",
                                evidence=EvidenceCitation(
                                    sequence_id="SEQ-1",
                                    step_id="S-BAD",
                                    status_code=201,
                                ),
                                redacted_placeholder_observed=True,
                            ),
                        ),
                        unmapped_authoritative_claims=("expected_outcomes[1]",),
                        summary="Partial verification for REQ-001.",
                    ),
                ),
                global_invariant_results=(),
                overall_verdict=OracleVerdictKind.FAIL,
                counts_by_verdict={"fail": 1},
            )
            fake_ver = MagicMock()
            fake_ver.list_runs.return_value = ()
            fake_ver.run_verification.return_value = RunRecord(
                workflow_id="wf_m4_01",
                project_id="proj-ver",
                status=WorkflowStatus.COMPLETED,
                spec_id=spec.spec_id,
                verification_report=report,
            )

            app = create_dashboard_app(verification_service=fake_ver)
            client = TestClient(app)
            hdr = _csrf(client)

            # Create project & save spec
            created = client.post(
                "/api/projects/create",
                json={"name": "VerDemo", "path": str(proj_dir)},
                headers=hdr,
            )
            self.assertEqual(created.status_code, 200)
            save_artifact(
                proj_dir,
                ArtifactCategory.REQUIREMENTS,
                "spec_main",
                serialize_spec(spec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            # Options endpoint lists persisted spec & requires explicit confirmation
            opts = client.get("/api/verification/options")
            self.assertEqual(opts.status_code, 200)
            self.assertTrue(opts.json()["requires_explicit_confirmation"])
            self.assertEqual(opts.json()["specs"], ["spec_main"])

            # Without explicit_confirm=true -> blocked, service NOT called
            blocked = client.post(
                "/api/verification/run",
                json={"spec_name": "spec_main", "explicit_confirm": False},
                headers=hdr,
            )
            self.assertEqual(blocked.status_code, 400)
            fake_ver.run_verification.assert_not_called()

            # Arbitrary target_base_url rejected by extra="forbid"
            bad_url = client.post(
                "/api/verification/run",
                json={
                    "spec_name": "spec_main",
                    "explicit_confirm": True,
                    "target_base_url": "http://169.254.169.254",
                },
                headers=hdr,
            )
            self.assertEqual(bad_url.status_code, 422)
            fake_ver.run_verification.assert_not_called()

            # Explicit confirmation executes via VerificationService and returns M4 report
            ran = client.post(
                "/api/verification/run",
                json={
                    "spec_name": "spec_main",
                    "run_name": "run_m4_01",
                    "explicit_confirm": True,
                },
                headers=hdr,
            )
            self.assertEqual(ran.status_code, 200)
            fake_ver.run_verification.assert_called_once()
            body = ran.json()
            self.assertEqual(body["run_id"], "run_m4_01")
            self.assertEqual(body["overall_verdict"], "fail")
            req0 = body["requirements"][0]
            self.assertEqual(req0["implementation_status"], "partially_implemented")
            self.assertTrue(req0["target_assertions"][0]["redacted_placeholder_observed"])
            self.assertEqual(req0["unmapped_authoritative_claims"], ["expected_outcomes[1]"])

            # Persisted run retrieval via GET /api/runs and GET /api/runs/{run_id}
            save_artifact(
                proj_dir,
                ArtifactCategory.RUNS,
                "run_m4_01",
                serialize_run_record(
                    RunRecord(
                        workflow_id="wf_m4_01",
                        project_id=created.json()["project_id"],
                        status=WorkflowStatus.COMPLETED,
                        spec_id=spec.spec_id,
                        verification_report=report,
                    )
                ),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            real_app = create_dashboard_app(default_project_root=proj_dir)
            real_client = TestClient(real_app)
            listed = real_client.get("/api/runs")
            self.assertEqual(listed.status_code, 200)
            self.assertEqual(listed.json()["runs"][0]["run_id"], "run_m4_01")

            detail = real_client.get("/api/runs/run_m4_01")
            self.assertEqual(detail.status_code, 200)
            self.assertEqual(detail.json()["requirements"][0]["verdict"], "fail")
            self.assertEqual(real_client.get("/api/runs/does_not_exist").status_code, 404)

    def test_coverage_analyze_m18_m19_and_security(self) -> None:
        from featureguard.coverage.assertion_meta import (
            ASSERTION_META_SCHEMA_VERSION,
            build_assertion_meta_sidecar,
            serialize_assertion_meta,
            validate_assertion_meta_ref,
        )
        from featureguard.oracle.models import (
            AssertionKind,
            AssertionResult,
            EvidenceCitation,
            ImplementationStatus,
            OracleAssertion,
            OracleMapping,
            OracleVerdictKind,
            RequirementBinding,
            RequirementVerificationResult,
            SequenceStepScope,
            VerificationReport,
        )

        with tempfile.TemporaryDirectory() as tmp:
            proj_dir = Path(tmp) / "cov_proj"
            spec = _sample_spec()
            spec_hashes = (spec.original_text_sha256, spec.normalized_text_sha256)
            mapping = OracleMapping(
                spec_id=spec.spec_id,
                bindings=(
                    RequirementBinding(
                        requirement_id="REQ-001",
                        scopes=(
                            SequenceStepScope(
                                sequence_id="SEQ-1",
                                target_step_ids=("S1",),
                            ),
                        ),
                        target_assertions=(
                            OracleAssertion(
                                assertion_id="A-1",
                                requirement_id="REQ-001",
                                claim_ref="expected_outcomes[0]",
                                sequence_id="SEQ-1",
                                step_id="S1",
                                kind=AssertionKind.HTTP_STATUS,
                                expected=201,
                            ),
                        ),
                    ),
                ),
            )
            report = VerificationReport(
                report_id="rep-cov-1",
                spec_id=spec.spec_id,
                original_text_sha256=spec.original_text_sha256,
                normalized_text_sha256=spec.normalized_text_sha256,
                run_id="run_cov_ok",
                requirement_results=(
                    RequirementVerificationResult(
                        requirement_id="REQ-001",
                        title="Create student",
                        spec_status=RequirementStatus.CLEAR,
                        verdict=OracleVerdictKind.PASS,
                        implementation_status=ImplementationStatus.IMPLEMENTED,
                        authoritative_claim_count=1,
                        non_authoritative_claim_count=0,
                        target_assertion_results=(
                            AssertionResult(
                                assertion_id="A-1",
                                claim_ref="expected_outcomes[0]",
                                verdict=OracleVerdictKind.PASS,
                                reason="Observed 201, expected 201.",
                                evidence=EvidenceCitation(
                                    sequence_id="SEQ-1",
                                    step_id="S1",
                                    status_code=201,
                                ),
                            ),
                        ),
                        summary="Passed.",
                    ),
                ),
                global_invariant_results=(),
                overall_verdict=OracleVerdictKind.PASS,
                counts_by_verdict={"pass": 1},
            )

            app = create_dashboard_app()
            client = TestClient(app)
            hdr = _csrf(client)
            created = client.post(
                "/api/projects/create",
                json={"name": "CovDemo", "path": str(proj_dir)},
                headers=hdr,
            )
            self.assertEqual(created.status_code, 200)
            proj_id = created.json()["project_id"]

            save_artifact(
                proj_dir,
                ArtifactCategory.REQUIREMENTS,
                "spec_cov",
                serialize_spec(spec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            # 1) Valid run WITH M19 sidecar -> LOADED
            sidecar = build_assertion_meta_sidecar(
                run_id="run_cov_ok",
                workflow_id="wf_cov_ok",
                spec_id=spec.spec_id,
                spec_hashes=spec_hashes,
                oracle_mapping=mapping,
                verification_report=report,
                sequence_summaries=(),
            )
            meta_sha = sidecar.content_sha256()
            meta_stem = f"run_cov_ok.{meta_sha[:12]}.assertion_meta"
            meta_ref = validate_assertion_meta_ref(f"{meta_stem}.json")
            save_artifact(
                proj_dir,
                ArtifactCategory.RUNS,
                meta_stem,
                serialize_assertion_meta(sidecar),
                schema_version=ASSERTION_META_SCHEMA_VERSION,
            )
            save_artifact(
                proj_dir,
                ArtifactCategory.RUNS,
                "run_cov_ok",
                serialize_run_record(
                    RunRecord(
                        workflow_id="wf_cov_ok",
                        project_id=proj_id,
                        status=WorkflowStatus.COMPLETED,
                        spec_id=spec.spec_id,
                        spec_hashes=spec_hashes,
                        verification_report=report,
                        assertion_meta_ref=meta_ref,
                        assertion_meta_sha256=meta_sha,
                    )
                ),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            ok = client.post(
                "/api/coverage/analyze",
                json={"spec_name": "spec_cov", "run_name": "run_cov_ok"},
                headers=hdr,
            )
            self.assertEqual(ok.status_code, 200)
            data = ok.json()
            self.assertTrue(data["advisory_only"])
            self.assertEqual(data["run_id"], "run_cov_ok")
            self.assertEqual(data["assertion_meta_status"], "loaded")
            self.assertEqual(data["strength_totals"]["weak"], 1)
            self.assertEqual(data["sufficiency_counts"]["sufficient"], 1)
            self.assertNotIn(str(proj_dir), ok.text)

            # 2) Legacy run WITHOUT sidecar -> unavailable_not_persisted
            save_artifact(
                proj_dir,
                ArtifactCategory.RUNS,
                "run_legacy",
                serialize_run_record(
                    RunRecord(
                        workflow_id="wf_legacy",
                        project_id=proj_id,
                        status=WorkflowStatus.COMPLETED,
                        spec_id=spec.spec_id,
                        verification_report=report,
                    )
                ),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            leg = client.post(
                "/api/coverage/analyze",
                json={"spec_name": "spec_cov", "run_name": "run_legacy"},
                headers=hdr,
            )
            self.assertEqual(leg.status_code, 200)
            self.assertEqual(leg.json()["assertion_meta_status"], "unavailable_not_persisted")

            # 3) Tampered sidecar digest -> rejected, M4 verdict untouched
            save_artifact(
                proj_dir,
                ArtifactCategory.RUNS,
                "run_bad_meta",
                serialize_run_record(
                    RunRecord(
                        workflow_id="wf_cov_ok",
                        project_id=proj_id,
                        status=WorkflowStatus.COMPLETED,
                        spec_id=spec.spec_id,
                        spec_hashes=spec_hashes,
                        verification_report=report,
                        assertion_meta_ref=meta_ref,
                        assertion_meta_sha256="0" * 64,
                    )
                ),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            rej = client.post(
                "/api/coverage/analyze",
                json={"spec_name": "spec_cov", "run_name": "run_bad_meta"},
                headers=hdr,
            )
            self.assertEqual(rej.status_code, 200)
            self.assertEqual(rej.json()["assertion_meta_status"], "rejected")
            self.assertEqual(rej.json()["requirements"][0]["m4_verdict"], "pass")

            # 4) Security: path traversal, extra raw path field, missing CSRF
            self.assertEqual(
                client.post(
                    "/api/coverage/analyze",
                    json={"spec_name": "spec_cov", "run_name": "../evil"},
                    headers=hdr,
                ).status_code,
                400,
            )
            self.assertEqual(
                client.post(
                    "/api/coverage/analyze",
                    json={"spec_name": "spec_cov", "run_name": "run_cov_ok", "source_root": str(proj_dir)},
                    headers=hdr,
                ).status_code,
                422,
            )
            self.assertEqual(
                client.post(
                    "/api/coverage/analyze",
                    json={"spec_name": "spec_cov", "run_name": "run_cov_ok"},
                ).status_code,
                403,
            )

    def test_reports_generate_preview_download_and_security(self) -> None:
        from featureguard.oracle.models import (
            AssertionResult,
            EvidenceCitation,
            ImplementationStatus,
            OracleVerdictKind,
            RequirementVerificationResult,
            VerificationReport,
        )

        with tempfile.TemporaryDirectory() as tmp:
            proj_dir = Path(tmp) / "rep_proj"
            spec = _sample_spec()
            report = VerificationReport(
                report_id="rep-exp-1",
                spec_id=spec.spec_id,
                original_text_sha256=spec.original_text_sha256,
                normalized_text_sha256=spec.normalized_text_sha256,
                run_id="run_rep_01",
                requirement_results=(
                    RequirementVerificationResult(
                        requirement_id="REQ-001",
                        title="Create student",
                        spec_status=RequirementStatus.CLEAR,
                        verdict=OracleVerdictKind.PASS,
                        implementation_status=ImplementationStatus.IMPLEMENTED,
                        authoritative_claim_count=1,
                        non_authoritative_claim_count=0,
                        target_assertion_results=(
                            AssertionResult(
                                assertion_id="A-1",
                                claim_ref="expected_outcomes[0]",
                                verdict=OracleVerdictKind.PASS,
                                reason="Observed 201 <script>alert(1)</script> expected 201.",
                                evidence=EvidenceCitation(
                                    sequence_id="SEQ-1",
                                    step_id="S1",
                                    status_code=201,
                                ),
                            ),
                        ),
                        summary="Passed.",
                    ),
                ),
                global_invariant_results=(),
                overall_verdict=OracleVerdictKind.PASS,
                counts_by_verdict={"pass": 1},
            )

            app = create_dashboard_app()
            client = TestClient(app)
            hdr = _csrf(client)
            created = client.post(
                "/api/projects/create",
                json={"name": "RepDemo", "path": str(proj_dir)},
                headers=hdr,
            )
            self.assertEqual(created.status_code, 200)
            proj_id = created.json()["project_id"]

            save_artifact(
                proj_dir,
                ArtifactCategory.RUNS,
                "run_rep_01",
                serialize_run_record(
                    RunRecord(
                        workflow_id="wf_rep_01",
                        project_id=proj_id,
                        status=WorkflowStatus.COMPLETED,
                        spec_id=spec.spec_id,
                        verification_report=report,
                    )
                ),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            # Unsupported format & arbitrary output_path rejected
            self.assertEqual(
                client.post(
                    "/api/reports/generate",
                    json={"run_name": "run_rep_01", "format": "pdf"},
                    headers=hdr,
                ).status_code,
                422,
            )
            self.assertEqual(
                client.post(
                    "/api/reports/generate",
                    json={"run_name": "run_rep_01", "format": "json", "output_path": "C:/evil.json"},
                    headers=hdr,
                ).status_code,
                422,
            )
            # Path traversal & missing CSRF rejected
            self.assertEqual(
                client.post(
                    "/api/reports/generate",
                    json={"run_name": "../evil", "format": "json"},
                    headers=hdr,
                ).status_code,
                400,
            )
            self.assertEqual(
                client.post(
                    "/api/reports/generate",
                    json={"run_name": "run_rep_01", "format": "json"},
                ).status_code,
                403,
            )

            # Generate JSON report
            jres = client.post(
                "/api/reports/generate",
                json={"run_name": "run_rep_01", "format": "json"},
                headers=hdr,
            )
            self.assertEqual(jres.status_code, 200)
            jdata = jres.json()
            self.assertEqual(jdata["format"], "json")
            self.assertEqual(jdata["overall_verdict"], "pass")
            self.assertEqual(jdata["run_id"], "run_rep_01")
            self.assertNotIn(str(proj_dir), jdata["filename"])
            jdl = client.get(jdata["download_url"])
            self.assertEqual(jdl.status_code, 200)
            self.assertIn("application/json", jdl.headers.get("content-type", ""))
            self.assertIn("attachment", jdl.headers.get("content-disposition", ""))

            # Generate Markdown report
            mres = client.post(
                "/api/reports/generate",
                json={"run_name": "run_rep_01", "format": "markdown"},
                headers=hdr,
            )
            self.assertEqual(mres.status_code, 200)
            mdata = mres.json()
            self.assertEqual(mdata["format"], "markdown")
            self.assertIn("wf_rep_01", mdata["preview_text"])
            mdl = client.get(mdata["download_url"])
            self.assertEqual(mdl.status_code, 200)
            self.assertIn("text/markdown", mdl.headers.get("content-type", ""))
            self.assertEqual(mdl.headers.get("x-content-type-options"), "nosniff")

            # List reports & download traversal blocked
            listed = client.get("/api/reports")
            self.assertEqual(listed.status_code, 200)
            self.assertEqual(listed.json()["supported_formats"], ["json", "markdown"])
            self.assertEqual(len(listed.json()["reports"]), 2)
            self.assertIn(
                client.get("/api/reports/download/..%2Ffeatureguard.json").status_code,
                (400, 404),
            )
            self.assertEqual(
                client.get("/api/reports/download/secret.txt").status_code,
                400,
            )

            # M4 verdict remains unchanged after report generation
            after = client.get("/api/runs/run_rep_01")
            self.assertEqual(after.status_code, 200)
            self.assertEqual(after.json()["overall_verdict"], "pass")

    def test_code_intel_m5_serializes_real_route_evidence_fields(self) -> None:
        from datetime import datetime, timezone

        from featureguard.code_intel import CodeAnalysisResult
        from featureguard.code_intel.models import (
            CodeEvidence,
            CodeLocation,
            FrameworkKind,
            RouteEvidence,
        )
        from featureguard.services.models import (
            DOMAIN_SERIALIZATION_VERSION,
            CodeIntelServiceResult,
        )

        route_full = RouteEvidence(
            route_id="RT-1",
            framework=FrameworkKind.FASTAPI,
            http_method="POST",
            path="/students",
            handler_qualified_name="app.main.create_student",
            location=CodeLocation(
                relative_path="app/main.py",
                file_sha256="a" * 64,
                line_start=12,
                line_end=20,
                char_col_start=0,
                char_col_end=30,
                utf8_col_start=0,
                utf8_col_end=30,
                excerpt="@app.post('/students')",
            ),
            request_schema_names=("StudentCreate",),
            response_schema_name="StudentOut",
            status_code_hint=201,
        )
        route_minimal = RouteEvidence(
            route_id="RT-2",
            framework=FrameworkKind.FLASK,
            http_method="GET",
            path="/health",
            handler_qualified_name="app.main.health",
            location=CodeLocation(
                relative_path="app/main.py",
                file_sha256="a" * 64,
                line_start=5,
                line_end=6,
                char_col_start=0,
                char_col_end=20,
                utf8_col_start=0,
                utf8_col_end=20,
                excerpt="@app.get('/health')",
            ),
        )
        fake_ci = MagicMock()
        fake_ci.analyze_source.return_value = CodeIntelServiceResult(
            analysis_id="CI-test-routes",
            source_root_label="demo",
            analyzed_at=datetime.now(timezone.utc),
            result=CodeAnalysisResult(
                evidence=CodeEvidence(
                    root_label="demo",
                    files=(),
                    symbols=(),
                    schemas=(),
                    routes=(route_full, route_minimal),
                    dependencies=(),
                    issues=(),
                ),
                traceability_links=(),
            ),
            schema_version=DOMAIN_SERIALIZATION_VERSION,
        )

        app = create_dashboard_app(
            allowed_source_roots={"demo": _COMPLETE_APP},
            code_intel_service=fake_ci,
        )
        client = TestClient(app)
        hdr = _csrf(client)
        res = client.post(
            "/api/code-intel/inspect",
            json={"source_id": "demo"},
            headers=hdr,
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["advisory"])
        self.assertFalse(body["authoritative_for_verdicts"])
        self.assertEqual(body["counts"]["routes"], 2)

        r0, r1 = body["routes"]
        self.assertEqual(r0["route_id"], "RT-1")
        self.assertEqual(r0["http_method"], "POST")
        self.assertEqual(r0["path"], "/students")
        self.assertEqual(r0["framework"], "fastapi")
        self.assertEqual(r0["handler_qualified_name"], "app.main.create_student")
        self.assertEqual(r0["relative_path"], "app/main.py")
        self.assertEqual(r0["line_start"], 12)
        self.assertEqual(r0["request_schema_names"], ["StudentCreate"])
        self.assertEqual(r0["response_schema_name"], "StudentOut")
        self.assertEqual(r0["status_code_hint"], 201)
        self.assertNotIn("method", r0)
        self.assertNotIn("handler_name", r0)

        self.assertEqual(r1["http_method"], "GET")
        self.assertEqual(r1["request_schema_names"], [])
        self.assertIsNone(r1["response_schema_name"])
        self.assertIsNone(r1["status_code_hint"])

    def test_code_intel_m10_stage_observability_on_self_source(self) -> None:
        src_root = _REPO_ROOT / "src" / "featureguard"
        app = create_dashboard_app(allowed_source_roots={"self": src_root})
        client = TestClient(app)
        hdr = _csrf(client)

        res = client.post(
            "/api/code-intel/deep",
            json={"source_id": "self"},
            headers=hdr,
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["advisory"])
        self.assertFalse(body["authoritative_for_verdicts"])
        self.assertTrue(body["truncated"])
        self.assertFalse(body["complete"])

        stages = {s["stage_id"]: s for s in body["stages"]}
        self.assertEqual(
            set(stages.keys()),
            {"codebase_index", "call_graph", "data_flow", "exec_paths", "evidence_mapping"},
        )

        # Call graph completes cleanly without truncation
        cg = stages["call_graph"]
        self.assertEqual(cg["status"], "complete")
        self.assertTrue(cg["complete"])
        self.assertFalse(cg["truncated"])
        self.assertGreater(cg["observed"]["edges"], 0)
        self.assertLess(cg["observed"]["edges"], cg["limits"]["max_edges"])

        # Data flow is truncated and reports grouped diagnostics + configured vs observed limits
        df = stages["data_flow"]
        self.assertEqual(df["status"], "incomplete")
        self.assertFalse(df["complete"])
        self.assertTrue(df["truncated"])
        self.assertEqual(df["observed"]["nodes"], df["limits"]["max_nodes"])
        self.assertEqual(df["observed"]["diagnostics"], df["limits"]["max_diagnostics"])
        self.assertIn("UNRESOLVED_CALL_FLOW", df["diagnostics"]["counts_by_code"])
        self.assertIn("FUNCTION_EXPR_LIMIT_EXCEEDED", df["diagnostics"]["counts_by_code"])
        self.assertEqual(
            sum(df["diagnostics"]["counts_by_code"].values()),
            df["diagnostics"]["total"],
        )

        # Execution paths is truncated and groups MAX_PATHS_PER_ENTRY_EXCEEDED
        ep = stages["exec_paths"]
        self.assertEqual(ep["status"], "incomplete")
        self.assertTrue(ep["truncated"])
        self.assertIn("MAX_PATHS_PER_ENTRY_EXCEEDED", ep["diagnostics"]["counts_by_code"])
        self.assertEqual(
            sum(ep["diagnostics"]["counts_by_code"].values()),
            ep["diagnostics"]["total"],
        )

        # Evidence mapping skipped honestly when no spec is selected
        em = stages["evidence_mapping"]
        self.assertEqual(em["status"], "skipped")
        self.assertIsNone(em["complete"])
        self.assertIsNone(em["truncated"])

        # Codebase Index does NOT expose is_complete -> must NOT claim COMPLETE
        idx_stage = stages["codebase_index"]
        self.assertEqual(idx_stage["status"], "not_truncated")
        self.assertIsNone(idx_stage["complete"])
        self.assertFalse(idx_stage["truncated"])
        self.assertIn("not exposed", idx_stage["explanation"].lower())

        # Security: raw source path not leaked
        self.assertNotIn(str(src_root), res.text)

    def test_m10_stage_status_semantics_and_badge_markup(self) -> None:
        from featureguard.dashboard.app import _derive_stage_status

        self.assertEqual(_derive_stage_status(complete=True, truncated=False), "complete")
        self.assertEqual(_derive_stage_status(complete=False, truncated=False), "incomplete")
        self.assertEqual(_derive_stage_status(complete=True, truncated=True), "incomplete")
        self.assertEqual(_derive_stage_status(complete=None, truncated=True), "incomplete")
        self.assertEqual(_derive_stage_status(complete=None, truncated=False), "not_truncated")
        self.assertEqual(_derive_stage_status(complete=None, truncated=None, skipped=True), "skipped")
        self.assertEqual(_derive_stage_status(complete=None, truncated=None), "unknown")

        js_text = (
            _REPO_ROOT / "src" / "featureguard" / "dashboard" / "static" / "app.js"
        ).read_text(encoding="utf-8")
        self.assertIn("Completion Not Exposed", js_text)
        self.assertIn("Not Truncated", js_text)
        self.assertIn("${statusBadge} ${truncBadge}", js_text)


if __name__ == "__main__":
    unittest.main()
