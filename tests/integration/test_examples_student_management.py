"""Automated integration and reproducibility tests for M9.5 Student Management examples."""

import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

from fastapi.testclient import TestClient

from examples.student_management.complete.app.main import (
    create_app as create_complete_app,
)
from examples.student_management.intentionally_imperfect.app.main import (
    create_app as create_imperfect_app,
)
from featureguard.cli import ExitCode, main
from featureguard.models import TestSequence, TestStep
from featureguard.oracle.evaluator import evaluate_spec
from featureguard.oracle.models import (
    AssertionKind,
    ImplementationStatus,
    OracleAssertion,
    OracleMapping,
    RequirementBinding,
    SequenceStepScope,
)
from featureguard.orchestrator import WorkflowStatus
from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.runner.config import RunnerLimits
from featureguard.runner.executor import run_sequence
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    CodeIntelService,
    ReportService,
    RunRecord,
    serialize_run_record,
    serialize_spec,
)


_REPO_ROOT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_health(base_url: str, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{base_url}/health", timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.15)
    raise RuntimeError(f"Example server at {base_url} did not become healthy within {timeout_s}s.")


def _start_example_server(module_path: str, port: int) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            module_path,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=str(_REPO_ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def _span(full_text: str, excerpt: str, line: int) -> SourceSpan:
    idx = full_text.index(excerpt)
    return SourceSpan(idx, idx + len(excerpt), line, line, excerpt)


def _build_complete_spec() -> ExpectedBehaviourSpec:
    l1 = "A user can register and log in."
    l2 = "An authenticated user can create a student and invalid input is rejected."
    l3 = "An authenticated user can retrieve and update an existing student."
    l4 = "An authenticated user can delete a student so retrieval returns 404."
    text = f"{l1}\n{l2}\n{l3}\n{l4}"
    return ExpectedBehaviourSpec(
        spec_id="SPEC-EX-COMP",
        original_text_sha256="a" * 64,
        normalized_text_sha256="b" * 64,
        requirements=(
            AtomicRequirement(
                requirement_id="REQ-001",
                title="Auth",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("register and log in", ProvenanceKind.EXPLICIT, _span(text, "register and log in", 1)),
                expected_outcomes=(
                    ProvenancedClaim("registration succeeds", ProvenanceKind.EXPLICIT, _span(text, "register", 1)),
                    ProvenancedClaim("token returned", ProvenanceKind.EXPLICIT, _span(text, "log in", 1)),
                ),
                constraints=(),
                invariants=(),
                source_span=_span(text, l1, 1),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-002",
                title="Create and validate student",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("create a student", ProvenanceKind.EXPLICIT, _span(text, "create a student", 2)),
                expected_outcomes=(
                    ProvenancedClaim("student created", ProvenanceKind.EXPLICIT, _span(text, "create a student", 2)),
                    ProvenancedClaim("invalid input is rejected", ProvenanceKind.EXPLICIT, _span(text, "invalid input is rejected", 2)),
                ),
                constraints=(),
                invariants=(),
                source_span=_span(text, l2, 2),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-003",
                title="Retrieve and update student",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("retrieve and update", ProvenanceKind.EXPLICIT, _span(text, "retrieve and update", 3)),
                expected_outcomes=(
                    ProvenancedClaim("student retrieved", ProvenanceKind.EXPLICIT, _span(text, "retrieve", 3)),
                    ProvenancedClaim("updated fields returned", ProvenanceKind.EXPLICIT, _span(text, "update", 3)),
                ),
                constraints=(),
                invariants=(),
                source_span=_span(text, l3, 3),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-004",
                title="Delete student",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("delete a student", ProvenanceKind.EXPLICIT, _span(text, "delete a student", 4)),
                expected_outcomes=(
                    ProvenancedClaim("delete returns 204", ProvenanceKind.EXPLICIT, _span(text, "delete a student", 4)),
                    ProvenancedClaim("retrieval returns 404", ProvenanceKind.EXPLICIT, _span(text, "retrieval returns 404", 4)),
                ),
                constraints=(),
                invariants=(),
                source_span=_span(text, l4, 4),
                status=RequirementStatus.CLEAR,
            ),
        ),
    )


def _build_complete_mapping(spec_id: str, seq_id: str) -> OracleMapping:
    return OracleMapping(
        spec_id=spec_id,
        bindings=(
            RequirementBinding(
                requirement_id="REQ-001",
                scopes=(SequenceStepScope(seq_id, ("S1-REG", "S2-LOG")),),
                target_assertions=(
                    OracleAssertion("A-1", "expected_outcomes[0]", seq_id, "S1-REG", AssertionKind.HTTP_STATUS, requirement_id="REQ-001", expected=201),
                    OracleAssertion("A-2", "expected_outcomes[1]", seq_id, "S2-LOG", AssertionKind.HTTP_STATUS, requirement_id="REQ-001", expected=200),
                ),
            ),
            RequirementBinding(
                requirement_id="REQ-002",
                scopes=(SequenceStepScope(seq_id, ("S3-CRT", "S4-BAD")),),
                target_assertions=(
                    OracleAssertion("A-3", "expected_outcomes[0]", seq_id, "S3-CRT", AssertionKind.HTTP_STATUS, requirement_id="REQ-002", expected=201),
                    OracleAssertion("A-4", "expected_outcomes[1]", seq_id, "S4-BAD", AssertionKind.HTTP_STATUS, requirement_id="REQ-002", expected=422),
                ),
            ),
            RequirementBinding(
                requirement_id="REQ-003",
                scopes=(SequenceStepScope(seq_id, ("S5-GET", "S6-PUT")),),
                target_assertions=(
                    OracleAssertion("A-5", "expected_outcomes[0]", seq_id, "S5-GET", AssertionKind.HTTP_STATUS, requirement_id="REQ-003", expected=200),
                    OracleAssertion("A-6", "expected_outcomes[1]", seq_id, "S6-PUT", AssertionKind.JSON_FIELD_EQUALS, requirement_id="REQ-003", json_path="$.name", expected="Alice Updated"),
                ),
            ),
            RequirementBinding(
                requirement_id="REQ-004",
                scopes=(SequenceStepScope(seq_id, ("S7-DEL", "S8-GET-AFTER-DEL")),),
                target_assertions=(
                    OracleAssertion("A-7", "expected_outcomes[0]", seq_id, "S7-DEL", AssertionKind.HTTP_STATUS, requirement_id="REQ-004", expected=204),
                    OracleAssertion("A-8", "expected_outcomes[1]", seq_id, "S8-GET-AFTER-DEL", AssertionKind.HTTP_STATUS, requirement_id="REQ-004", expected=404),
                ),
            ),
        ),
    )


def _build_imperfect_spec() -> ExpectedBehaviourSpec:
    l1 = "A user can register and log in."
    l2 = "An authenticated user can create a student and invalid input is rejected."
    l3 = "An authenticated user can delete a student so retrieval returns 404."
    l4 = "An authenticated administrator can export a student transcript PDF."
    text = f"{l1}\n{l2}\n{l3}\n{l4}"
    return ExpectedBehaviourSpec(
        spec_id="SPEC-EX-IMP",
        original_text_sha256="a" * 64,
        normalized_text_sha256="b" * 64,
        requirements=(
            AtomicRequirement(
                requirement_id="REQ-001",
                title="Auth",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("log in", ProvenanceKind.EXPLICIT, _span(text, "log in", 1)),
                expected_outcomes=(
                    ProvenancedClaim("registration succeeds", ProvenanceKind.EXPLICIT, _span(text, "register", 1)),
                    ProvenancedClaim("token returned", ProvenanceKind.EXPLICIT, _span(text, "log in", 1)),
                ),
                constraints=(),
                invariants=(),
                source_span=_span(text, l1, 1),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-002",
                title="Create and validate student",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("create a student", ProvenanceKind.EXPLICIT, _span(text, "create a student", 2)),
                expected_outcomes=(
                    ProvenancedClaim("student created", ProvenanceKind.EXPLICIT, _span(text, "create a student", 2)),
                    ProvenancedClaim("invalid input is rejected", ProvenanceKind.EXPLICIT, _span(text, "invalid input is rejected", 2)),
                ),
                constraints=(),
                invariants=(),
                source_span=_span(text, l2, 2),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-003",
                title="Delete student",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("delete a student", ProvenanceKind.EXPLICIT, _span(text, "delete a student", 3)),
                expected_outcomes=(
                    ProvenancedClaim("retrieval returns 404", ProvenanceKind.EXPLICIT, _span(text, "retrieval returns 404", 3)),
                ),
                constraints=(),
                invariants=(),
                source_span=_span(text, l3, 3),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-004",
                title="Export transcript PDF",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("export a student transcript PDF", ProvenanceKind.EXPLICIT, _span(text, "export a student transcript PDF", 4)),
                expected_outcomes=(
                    ProvenancedClaim("PDF exported", ProvenanceKind.EXPLICIT, _span(text, "export a student transcript PDF", 4)),
                ),
                constraints=(),
                invariants=(),
                source_span=_span(text, l4, 4),
                status=RequirementStatus.CLEAR,
            ),
        ),
    )


def _build_imperfect_mapping(spec_id: str, seq_id: str) -> OracleMapping:
    return OracleMapping(
        spec_id=spec_id,
        bindings=(
            RequirementBinding(
                requirement_id="REQ-001",
                scopes=(SequenceStepScope(seq_id, ("S1-REG", "S2-LOG")),),
                target_assertions=(
                    OracleAssertion("A-1", "expected_outcomes[0]", seq_id, "S1-REG", AssertionKind.HTTP_STATUS, requirement_id="REQ-001", expected=201),
                    OracleAssertion("A-2", "expected_outcomes[1]", seq_id, "S2-LOG", AssertionKind.HTTP_STATUS, requirement_id="REQ-001", expected=200),
                ),
            ),
            RequirementBinding(
                requirement_id="REQ-002",
                scopes=(SequenceStepScope(seq_id, ("S3-CRT", "S4-BAD")),),
                target_assertions=(
                    OracleAssertion("A-3", "expected_outcomes[0]", seq_id, "S3-CRT", AssertionKind.HTTP_STATUS, requirement_id="REQ-002", expected=201),
                    OracleAssertion("A-4", "expected_outcomes[1]", seq_id, "S4-BAD", AssertionKind.HTTP_STATUS, requirement_id="REQ-002", expected=422),
                ),
            ),
            RequirementBinding(
                requirement_id="REQ-003",
                scopes=(SequenceStepScope(seq_id, ("S6-GET-AFTER-DEL",)),),
                target_assertions=(
                    OracleAssertion("A-5", "expected_outcomes[0]", seq_id, "S6-GET-AFTER-DEL", AssertionKind.HTTP_STATUS, requirement_id="REQ-003", expected=404),
                ),
            ),
        ),
    )


class TestExamplesStudentManagement(unittest.TestCase):
    """End-to-end tests for M9.5 Student Management example apps and FeatureGuard integration."""

    def test_complete_app_lifecycle_and_state_reset(self) -> None:
        client = TestClient(create_complete_app())

        self.assertEqual(client.get("/health").status_code, 200)
        self.assertEqual(client.get("/students/STU-001").status_code, 401)

        reg = client.post("/auth/register", json={"username": "admin_demo", "password": "demo-password-1"})
        self.assertEqual(reg.status_code, 201)
        dup = client.post("/auth/register", json={"username": "admin_demo", "password": "demo-password-1"})
        self.assertEqual(dup.status_code, 409)

        bad_login = client.post("/auth/login", json={"username": "admin_demo", "password": "wrong"})
        self.assertEqual(bad_login.status_code, 401)

        login = client.post("/auth/login", json={"username": "admin_demo", "password": "demo-password-1"})
        self.assertEqual(login.status_code, 200)
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        invalid_create = client.post(
            "/students",
            headers=headers,
            json={"name": " ", "email": "not-an-email", "age": 12},
        )
        self.assertEqual(invalid_create.status_code, 422)

        created = client.post(
            "/students",
            headers=headers,
            json={"name": "Alice", "email": "alice@example.edu", "age": 20},
        )
        self.assertEqual(created.status_code, 201)
        student_id = created.json()["id"]
        self.assertEqual(created.json()["status"], "active")

        fetched = client.get(f"/students/{student_id}", headers=headers)
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.json()["name"], "Alice")

        updated = client.put(
            f"/students/{student_id}",
            headers=headers,
            json={"name": "Alice Updated", "age": 21},
        )
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.json()["name"], "Alice Updated")

        deleted = client.delete(f"/students/{student_id}", headers=headers)
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(client.get(f"/students/{student_id}", headers=headers).status_code, 404)

        # Fresh create_app() instance provides isolated state reset.
        reset_client = TestClient(create_complete_app())
        re_reg = reset_client.post("/auth/register", json={"username": "admin_demo", "password": "demo-password-1"})
        self.assertEqual(re_reg.status_code, 201)

    def test_imperfect_app_lifecycle_and_deliberate_defects(self) -> None:
        client = TestClient(create_imperfect_app())

        self.assertEqual(client.get("/health").status_code, 200)
        self.assertEqual(
            client.post("/auth/register", json={"username": "admin_demo", "password": "demo-password-1"}).status_code,
            201,
        )
        login = client.post("/auth/login", json={"username": "admin_demo", "password": "demo-password-1"})
        self.assertEqual(login.status_code, 200)
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        # Deliberate defect 1: invalid email and age < 16 are accepted (201 instead of 422).
        bad_student = client.post(
            "/students",
            headers=headers,
            json={"name": "Bad", "email": "not-an-email", "age": 5},
        )
        self.assertEqual(bad_student.status_code, 201)

        valid_student = client.post(
            "/students",
            headers=headers,
            json={"name": "Bob", "email": "bob@example.edu", "age": 21},
        )
        self.assertEqual(valid_student.status_code, 201)
        sid = valid_student.json()["id"]

        self.assertEqual(client.get(f"/students/{sid}", headers=headers).status_code, 200)
        self.assertEqual(
            client.put(f"/students/{sid}", headers=headers, json={"name": "Bob Updated"}).status_code,
            200,
        )

        # Deliberate defect 2: DELETE returns 204, but record remains retrievable with 200.
        self.assertEqual(client.delete(f"/students/{sid}", headers=headers).status_code, 204)
        self.assertEqual(client.get(f"/students/{sid}", headers=headers).status_code, 200)

        # Deliberate defect 3: transcript export endpoint is unimplemented.
        self.assertEqual(client.get(f"/students/{sid}/transcript", headers=headers).status_code, 404)

        # Fresh create_app() instance provides isolated state reset.
        reset_client = TestClient(create_imperfect_app())
        self.assertEqual(
            reset_client.post("/auth/register", json={"username": "admin_demo", "password": "demo-password-1"}).status_code,
            201,
        )

    def test_code_intelligence_inspection_and_traceability(self) -> None:
        for label, rel_path, expected_symbols in (
            ("complete", "examples/student_management/complete/app", 27),
            ("imperfect", "examples/student_management/intentionally_imperfect/app", 24),
        ):
            out = io.StringIO()
            code = main(
                ["--json", "code", "inspect", "--source", str(_REPO_ROOT / rel_path)],
                stdout=out,
                stderr=io.StringIO(),
            )
            self.assertEqual(code, int(ExitCode.OK), msg=f"code inspect failed for {label}")
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["advisory"])
            self.assertEqual(payload["counts"]["files"], 4)
            self.assertEqual(payload["counts"]["schemas"], 7)
            self.assertEqual(payload["counts"]["symbols"], expected_symbols)
            # M5 extract_framework_routes inspects top-level module functions; nested create_app() handlers yield 0 routes.
            self.assertEqual(payload["counts"]["routes"], 0)

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "fg_trace_proj"
            create_project(proj, "StudentTraceDemo")
            spec = _build_complete_spec()
            save_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                "spec",
                serialize_spec(spec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            svc = CodeIntelService()
            res = svc.analyze_source(
                _REPO_ROOT / "examples/student_management/complete/app",
                project_root=proj,
                spec_name="spec",
                save_as="scan_01",
            )
            summary = svc.summarize_traceability(res)
            self.assertTrue(summary["advisory"])
            self.assertFalse(summary["authoritative_for_verdicts"])
            self.assertGreater(len(res.result.traceability_links), 0)

    def test_complete_example_m2_runner_m4_oracle_and_report(self) -> None:
        port = _free_port()
        proc = _start_example_server("examples.student_management.complete.app.main:app", port)
        try:
            base_url = f"http://127.0.0.1:{port}"
            _wait_for_health(base_url)
            seq = TestSequence(
                sequence_id="SEQ-COMP",
                name="Complete Example Verification",
                steps=(
                    TestStep("S1-REG", "POST", "/auth/register", body={"username": "adm", "password": "demo-password-1"}),
                    TestStep("S2-LOG", "POST", "/auth/login", body={"username": "adm", "password": "demo-password-1"}, extract_vars={"token": "$.access_token"}),
                    TestStep("S3-CRT", "POST", "/students", headers={"Authorization": "Bearer {{token}}"}, body={"name": "Alice", "email": "alice@example.edu", "age": 20}, extract_vars={"sid": "$.id"}),
                    TestStep("S4-BAD", "POST", "/students", headers={"Authorization": "Bearer {{token}}"}, body={"name": "Bad", "email": "not-an-email", "age": 10}),
                    TestStep("S5-GET", "GET", "/students/{{sid}}", headers={"Authorization": "Bearer {{token}}"}),
                    TestStep("S6-PUT", "PUT", "/students/{{sid}}", headers={"Authorization": "Bearer {{token}}"}, body={"name": "Alice Updated"}),
                    TestStep("S7-DEL", "DELETE", "/students/{{sid}}", headers={"Authorization": "Bearer {{token}}"}),
                    TestStep("S8-GET-AFTER-DEL", "GET", "/students/{{sid}}", headers={"Authorization": "Bearer {{token}}"}),
                ),
            )
            trace = run_sequence(base_url, seq, limits=RunnerLimits())
            self.assertEqual([obs.status_code for obs in trace.observations], [201, 200, 201, 422, 200, 200, 204, 404])

            spec = _build_complete_spec()
            mapping = _build_complete_mapping("SPEC-EX-COMP", "SEQ-COMP")
            report = evaluate_spec(spec, mapping, {"SEQ-COMP": seq}, {"SEQ-COMP": trace})
            verdicts = {r.requirement_id: r.implementation_status for r in report.requirement_results}
            self.assertEqual(
                verdicts,
                {
                    "REQ-001": ImplementationStatus.IMPLEMENTED,
                    "REQ-002": ImplementationStatus.IMPLEMENTED,
                    "REQ-003": ImplementationStatus.IMPLEMENTED,
                    "REQ-004": ImplementationStatus.IMPLEMENTED,
                },
            )

            with tempfile.TemporaryDirectory() as tmp:
                proj = Path(tmp) / "fg_comp_proj"
                handle = create_project(proj, "CompleteReportDemo")
                record = RunRecord(
                    workflow_id="WF-EX-COMP",
                    project_id=handle.metadata.project_id,
                    status=WorkflowStatus.COMPLETED,
                    spec_id=spec.spec_id,
                    verification_report=report,
                )
                save_artifact(
                    proj,
                    ArtifactCategory.RUNS,
                    "run_comp",
                    serialize_run_record(record),
                    schema_version=DOMAIN_SERIALIZATION_VERSION,
                )
                rep_svc = ReportService()
                json_path = rep_svc.export_run_json(proj, "run_comp")
                md_path, md_text = rep_svc.export_run_markdown(proj, "run_comp")
                self.assertTrue(json_path.is_file())
                self.assertTrue(md_path.is_file())
                self.assertIn("REQ-001", md_text)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_imperfect_example_m2_runner_m4_oracle_and_report(self) -> None:
        port = _free_port()
        proc = _start_example_server("examples.student_management.intentionally_imperfect.app.main:app", port)
        try:
            base_url = f"http://127.0.0.1:{port}"
            _wait_for_health(base_url)
            seq = TestSequence(
                sequence_id="SEQ-IMP",
                name="Imperfect Example Verification",
                steps=(
                    TestStep("S1-REG", "POST", "/auth/register", body={"username": "adm", "password": "demo-password-1"}),
                    TestStep("S2-LOG", "POST", "/auth/login", body={"username": "adm", "password": "demo-password-1"}, extract_vars={"token": "$.access_token"}),
                    TestStep("S3-CRT", "POST", "/students", headers={"Authorization": "Bearer {{token}}"}, body={"name": "Bob", "email": "bob@example.edu", "age": 21}, extract_vars={"sid": "$.id"}),
                    TestStep("S4-BAD", "POST", "/students", headers={"Authorization": "Bearer {{token}}"}, body={"name": "Bad", "email": "bad-email", "age": 5}),
                    TestStep("S5-DEL", "DELETE", "/students/{{sid}}", headers={"Authorization": "Bearer {{token}}"}),
                    TestStep("S6-GET-AFTER-DEL", "GET", "/students/{{sid}}", headers={"Authorization": "Bearer {{token}}"}),
                ),
            )
            trace = run_sequence(base_url, seq, limits=RunnerLimits())
            self.assertEqual([obs.status_code for obs in trace.observations], [201, 200, 201, 201, 204, 200])

            spec = _build_imperfect_spec()
            mapping = _build_imperfect_mapping("SPEC-EX-IMP", "SEQ-IMP")
            report = evaluate_spec(spec, mapping, {"SEQ-IMP": seq}, {"SEQ-IMP": trace})
            verdicts = {r.requirement_id: r.implementation_status for r in report.requirement_results}
            # M26: FAIL with zero passed assertions maps to MISSING; mixed pass+fail stays PARTIALLY_IMPLEMENTED.
            self.assertEqual(
                verdicts,
                {
                    "REQ-001": ImplementationStatus.IMPLEMENTED,
                    "REQ-002": ImplementationStatus.PARTIALLY_IMPLEMENTED,
                    "REQ-003": ImplementationStatus.MISSING,
                    "REQ-004": ImplementationStatus.UNVERIFIED,
                },
            )

            with tempfile.TemporaryDirectory() as tmp:
                proj = Path(tmp) / "fg_imp_proj"
                handle = create_project(proj, "ImperfectReportDemo")
                record = RunRecord(
                    workflow_id="WF-EX-IMP",
                    project_id=handle.metadata.project_id,
                    status=WorkflowStatus.COMPLETED,
                    spec_id=spec.spec_id,
                    verification_report=report,
                )
                save_artifact(
                    proj,
                    ArtifactCategory.RUNS,
                    "run_imp",
                    serialize_run_record(record),
                    schema_version=DOMAIN_SERIALIZATION_VERSION,
                )
                rep_svc = ReportService()
                json_path = rep_svc.export_run_json(proj, "run_imp")
                md_path, md_text = rep_svc.export_run_markdown(proj, "run_imp")
                self.assertTrue(json_path.is_file())
                self.assertTrue(md_path.is_file())
                self.assertIn("REQ-003", md_text)
        finally:
            proc.terminate()
            proc.wait(timeout=5)
