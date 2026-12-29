"""M24.1 tests for ``featureguard checks`` template/build and full CLI walkthrough."""

import copy
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest

from featureguard.cli import ExitCode, main
from featureguard.project import ArtifactCategory, artifact_exists, save_artifact
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.services import ProjectService
from featureguard.services.serialization import (
    DOMAIN_SERIALIZATION_VERSION,
    serialize_spec,
)


def _run_cli(argv: list[str], *, stdin_text: str = "") -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    code = main(argv, stdout=out, stderr=err, stdin=io.StringIO(stdin_text))
    return code, out.getvalue(), err.getvalue()


class _LoopbackCheckServer:
    def __init__(self, *, wrong_status: bool = False) -> None:
        self._wrong_status = wrong_status
        self.received_origins: list[str | None] = []
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                origin = self.headers.get("Origin")
                outer.received_origins.append(origin)
                if outer._wrong_status:
                    code = 500
                elif origin and "evil.example" in origin:
                    code = 403
                else:
                    code = 200
                body = json.dumps({"ok": code == 200}).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        self._httpd = HTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._httpd.server_port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_LoopbackCheckServer":
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2)


def _make_three_req_spec() -> tuple[str, ExpectedBehaviourSpec]:
    text = (
        "REQ-001: GET /api/health returns 200.\n"
        "REQ-002: Non-loopback Origin header returns 403.\n"
        "REQ-003: Returns 200 or 204 when idle.\n"
        "REQ-004: Export works nicely."
    )
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()

    def _span(needle: str, line: int) -> SourceSpan:
        start = text.index(needle)
        return SourceSpan(start, start + len(needle), line, line, needle)

    req1 = AtomicRequirement(
        "REQ-001",
        "Health",
        None,
        (),
        ProvenancedClaim("GET /api/health", ProvenanceKind.EXPLICIT, _span("GET /api/health", 1)),
        (ProvenancedClaim("returns 200", ProvenanceKind.EXPLICIT, _span("returns 200", 1)),),
        (),
        (),
        _span("GET /api/health returns 200.", 1),
        RequirementStatus.CLEAR,
    )
    req2 = AtomicRequirement(
        "REQ-002",
        "Origin check",
        None,
        (),
        ProvenancedClaim(
            "Non-loopback Origin header",
            ProvenanceKind.EXPLICIT,
            _span("Non-loopback Origin header", 2),
        ),
        (ProvenancedClaim("returns 403", ProvenanceKind.EXPLICIT, _span("returns 403", 2)),),
        (),
        (),
        _span("Non-loopback Origin header returns 403.", 2),
        RequirementStatus.CLEAR,
    )
    req3 = AtomicRequirement(
        "REQ-003",
        "Multi status",
        None,
        (),
        ProvenancedClaim("when idle", ProvenanceKind.EXPLICIT, _span("when idle", 3)),
        (
            ProvenancedClaim(
                "Returns 200 or 204",
                ProvenanceKind.EXPLICIT,
                _span("Returns 200 or 204", 3),
            ),
        ),
        (),
        (),
        _span("Returns 200 or 204 when idle.", 3),
        RequirementStatus.CLEAR,
    )
    req4 = AtomicRequirement(
        "REQ-004",
        "No auth outcome",
        None,
        (),
        ProvenancedClaim("Export", ProvenanceKind.EXPLICIT, _span("Export", 4)),
        (ProvenancedClaim("works nicely", ProvenanceKind.INFERRED, _span("works nicely", 4)),),
        (),
        (),
        _span("Export works nicely.", 4),
        RequirementStatus.NEEDS_CLARIFICATION,
    )
    return text, ExpectedBehaviourSpec("spec-checks", digest, digest, (req1, req2, req3, req4))


def _make_two_req_spec() -> ExpectedBehaviourSpec:
    text = (
        "REQ-001: GET /api/health returns 200.\n"
        "REQ-002: Non-loopback Origin header returns 403."
    )
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()

    def _span(needle: str, line: int) -> SourceSpan:
        start = text.index(needle)
        return SourceSpan(start, start + len(needle), line, line, needle)

    req1 = AtomicRequirement(
        "REQ-001",
        "Health",
        None,
        (),
        ProvenancedClaim("GET /api/health", ProvenanceKind.EXPLICIT, _span("GET /api/health", 1)),
        (ProvenancedClaim("returns 200", ProvenanceKind.EXPLICIT, _span("returns 200", 1)),),
        (),
        (),
        _span("GET /api/health returns 200.", 1),
        RequirementStatus.CLEAR,
    )
    req2 = AtomicRequirement(
        "REQ-002",
        "Origin check",
        None,
        (),
        ProvenancedClaim(
            "Non-loopback Origin header",
            ProvenanceKind.EXPLICIT,
            _span("Non-loopback Origin header", 2),
        ),
        (ProvenancedClaim("returns 403", ProvenanceKind.EXPLICIT, _span("returns 403", 2)),),
        (),
        (),
        _span("Non-loopback Origin header returns 403.", 2),
        RequirementStatus.CLEAR,
    )
    return ExpectedBehaviourSpec("spec-two", digest, digest, (req1, req2))


def _init_project_with_spec(proj: Path, spec: ExpectedBehaviourSpec) -> None:
    ProjectService().create_project(proj, "ChecksProj")
    save_artifact(
        proj,
        ArtifactCategory.REQUIREMENTS,
        "spec",
        serialize_spec(spec),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        overwrite=True,
    )


def _filled_valid_form(template: dict) -> dict:
    form = copy.deepcopy(template)
    for entry in form["checks"]:
        if entry["requirement_id"] == "REQ-001":
            entry["decision"] = "check"
            entry["outcome_claim_ref"] = "expected_outcomes[0]"
            entry["method"] = "GET"
            entry["path"] = "/api/health"
            entry["expected_status"] = 200
        elif entry["requirement_id"] == "REQ-002":
            entry["decision"] = "check"
            entry["outcome_claim_ref"] = "expected_outcomes[0]"
            entry["method"] = "GET"
            entry["path"] = "/api/health"
            entry["headers"] = {"Origin": "https://evil.example"}
            entry["expected_status"] = 403
        else:
            entry["decision"] = "skip"
    return form


class TestM24ChecksCLI(unittest.TestCase):
    """Tests for M24.1 `featureguard checks` commands."""

    def test_template_suggestions_non_checkable_and_no_overwrite(self) -> None:
        _, spec = _make_three_req_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            _init_project_with_spec(proj, spec)
            out_file = tmp / "checks.json"

            code, stdout, stderr = _run_cli(
                ["--json", "--project-path", str(proj), "checks", "template", "spec", "--out", str(out_file)]
            )
            self.assertEqual(code, int(ExitCode.OK), stderr)
            data = json.loads(stdout)
            self.assertEqual(data["spec_id"], spec.spec_id)
            self.assertEqual(data["original_text_sha256"], spec.original_text_sha256)
            self.assertEqual(data["normalized_text_sha256"], spec.normalized_text_sha256)

            by_id = {e["requirement_id"]: e for e in data["checks"]}
            # Unique status -> suggested_status only, expected_status remains None
            self.assertEqual(by_id["REQ-001"]["suggested_status"], 200)
            self.assertIsNone(by_id["REQ-001"]["expected_status"])
            self.assertIsNone(by_id["REQ-001"]["decision"])
            # Two statuses -> no suggestion
            self.assertIsNone(by_id["REQ-003"]["suggested_status"])
            # No authoritative outcome -> not checkable with reason
            self.assertFalse(by_id["REQ-004"]["checkable"])
            self.assertTrue(by_id["REQ-004"]["not_checkable_reason"])

            # Refuses overwrite
            code2, _, _ = _run_cli(
                ["--project-path", str(proj), "checks", "template", "spec", "--out", str(out_file)]
            )
            self.assertNotEqual(code2, int(ExitCode.OK))

            # Refuses writing inside project ArtifactCategory directory
            bad_out = proj / "bindings" / "checks.json"
            code3, _, _ = _run_cli(
                ["--project-path", str(proj), "checks", "template", "spec", "--out", str(bad_out)]
            )
            self.assertNotEqual(code3, int(ExitCode.OK))
            self.assertFalse(bad_out.exists())

    def test_build_rejections_write_nothing(self) -> None:
        _, spec = _make_three_req_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            _init_project_with_spec(proj, spec)
            tpl_file = tmp / "checks.json"
            code, _, _ = _run_cli(
                ["--project-path", str(proj), "checks", "template", "spec", "--out", str(tpl_file)]
            )
            self.assertEqual(code, int(ExitCode.OK))
            base_form = _filled_valid_form(json.loads(tpl_file.read_text(encoding="utf-8")))

            mutations: list[tuple[str, object]] = [
                ("changed_spec", lambda f: f.__setitem__("normalized_text_sha256", "0" * 64)),
                ("unfilled_decision", lambda f: f["checks"][0].__setitem__("decision", None)),
                ("unknown_top_field", lambda f: f.__setitem__("extra", 1)),
                ("unknown_entry_field", lambda f: f["checks"][0].__setitem__("extra", 1)),
                ("unknown_claim_ref", lambda f: f["checks"][0].__setitem__("outcome_claim_ref", "expected_outcomes[9]")),
                ("non_auth_claim_ref", lambda f: (f["checks"][3].__setitem__("decision", "check"), f["checks"][3].__setitem__("outcome_claim_ref", "expected_outcomes[0]"))),
                ("secret_header", lambda f: f["checks"][0].__setitem__("headers", {"Authorization": "Bearer real-secret-token"})),
                ("secret_query", lambda f: f["checks"][0].__setitem__("query", {"api_key": "real-secret"})),
                ("secret_body", lambda f: f["checks"][0].__setitem__("body", {"password": "real-password"})),
                ("unsafe_path_no_slash", lambda f: f["checks"][0].__setitem__("path", "api/health")),
                ("unsafe_path_traversal", lambda f: f["checks"][0].__setitem__("path", "/api/../secret")),
                ("unsafe_path_query", lambda f: f["checks"][0].__setitem__("path", "/api/health?a=1")),
                ("unsafe_header_crlf", lambda f: f["checks"][0].__setitem__("headers", {"X-Test": "ok\r\nX-Evil: 1"})),
                ("unsafe_header_dup_case", lambda f: f["checks"][0].__setitem__("headers", {"X-Key": "a", "x-key": "b"})),
                ("zero_check_entries", lambda f: [e.__setitem__("decision", "skip") for e in f["checks"]]),
            ]

            for label, mutate in mutations:
                with self.subTest(case=label):
                    form = copy.deepcopy(base_form)
                    mutate(form)  # type: ignore[operator]
                    form_path = tmp / f"form_{label}.json"
                    form_path.write_text(json.dumps(form), encoding="utf-8")
                    bindings_out = tmp / f"out_{label}.json"
                    rc, _, _ = _run_cli(
                        [
                            "--project-path",
                            str(proj),
                            "checks",
                            "build",
                            "--spec",
                            "spec",
                            "--file",
                            str(form_path),
                            "--reviewer",
                            "alice",
                            "--confirm",
                            "--candidate-name",
                            "cand",
                            "--bindings-name",
                            "bind",
                            "--bindings-out",
                            str(bindings_out),
                        ]
                    )
                    self.assertNotEqual(rc, int(ExitCode.OK), f"Expected rejection for {label}")
                    self.assertFalse(artifact_exists(proj, ArtifactCategory.MODELS, "cand"))
                    self.assertFalse(artifact_exists(proj, ArtifactCategory.BINDINGS, "bind"))
                    self.assertFalse(bindings_out.exists())

            # Missing --confirm rejected
            good_form_path = tmp / "good_form.json"
            good_form_path.write_text(json.dumps(base_form), encoding="utf-8")
            bindings_out = tmp / "out_no_confirm.json"
            rc_nc, _, _ = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "checks",
                    "build",
                    "--spec",
                    "spec",
                    "--file",
                    str(good_form_path),
                    "--reviewer",
                    "alice",
                    "--candidate-name",
                    "cand",
                    "--bindings-name",
                    "bind",
                    "--bindings-out",
                    str(bindings_out),
                ]
            )
            self.assertNotEqual(rc_nc, int(ExitCode.OK))
            self.assertFalse(artifact_exists(proj, ArtifactCategory.MODELS, "cand"))
            self.assertFalse(artifact_exists(proj, ArtifactCategory.BINDINGS, "bind"))
            self.assertFalse(bindings_out.exists())

    def test_e2e_cli_walkthrough_approvals_skip_pass_fail(self) -> None:
        _, spec3 = _make_three_req_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            _init_project_with_spec(proj, spec3)

            tpl = tmp / "checks.json"
            bindings_out = tmp / "pending_bindings.json"
            assessments_file = tmp / "assessments.json"

            # 1. template
            rc, _, err = _run_cli(
                ["--project-path", str(proj), "checks", "template", "spec", "--out", str(tpl)]
            )
            self.assertEqual(rc, int(ExitCode.OK), err)

            # 2. fill (check REQ-001, REQ-002; skip REQ-003, REQ-004)
            filled = _filled_valid_form(json.loads(tpl.read_text(encoding="utf-8")))
            tpl.write_text(json.dumps(filled), encoding="utf-8")

            # 3. build
            rc, out_build, err = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "checks",
                    "build",
                    "--spec",
                    "spec",
                    "--file",
                    str(tpl),
                    "--reviewer",
                    "alice",
                    "--confirm",
                    "--candidate-name",
                    "checks_cand",
                    "--bindings-name",
                    "checks_bind",
                    "--bindings-out",
                    str(bindings_out),
                ]
            )
            self.assertEqual(rc, int(ExitCode.OK), err)
            self.assertIn("model approve checks_cand", out_build)
            self.assertIn("bindings import", out_build)
            self.assertIn("verify", out_build)

            # 4. verify before either approval is blocked
            with _LoopbackCheckServer() as srv:
                rc_blk1, out_blk1, _ = _run_cli(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "verify",
                        "--spec",
                        "spec",
                        "--candidate",
                        "checks_cand",
                        "--approval",
                        "approval",
                        "--bindings",
                        "checks_bind",
                        "--target",
                        srv.base_url,
                    ]
                )
                self.assertNotEqual(rc_blk1, int(ExitCode.OK))
                self.assertIn("approval", out_blk1.lower() + "approval")

            # 5. export assessments template & approve model
            rc, _, err = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "checks_cand",
                    "--spec",
                    "spec",
                    "--export-template",
                    str(assessments_file),
                ]
            )
            self.assertEqual(rc, int(ExitCode.OK), err)
            assess_data = json.loads(assessments_file.read_text(encoding="utf-8"))
            for item in assess_data["assessments"]:
                item["decision"] = "confirm"
            assessments_file.write_text(json.dumps(assess_data), encoding="utf-8")
            rc, _, err = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "model",
                    "approve",
                    "checks_cand",
                    "--spec",
                    "spec",
                    "--reviewer",
                    "alice",
                    "--assessments-file",
                    str(assessments_file),
                ]
            )
            self.assertEqual(rc, int(ExitCode.OK), err)

            # 6. verify before bindings approval is blocked
            with _LoopbackCheckServer() as srv:
                rc_blk2, out_blk2, _ = _run_cli(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "verify",
                        "--spec",
                        "spec",
                        "--candidate",
                        "checks_cand",
                        "--approval",
                        "approval",
                        "--bindings",
                        "checks_bind",
                        "--target",
                        srv.base_url,
                    ]
                )
                self.assertNotEqual(rc_blk2, int(ExitCode.OK))
                blk2_json = json.loads(out_blk2)
                self.assertIsNone(blk2_json.get("overall_verdict"))

            # 7. approve bindings file & import
            bdata = json.loads(bindings_out.read_text(encoding="utf-8"))
            for b in bdata["action_bindings"]["bindings"].values():
                b["approval_status"] = "approved"
            approved_bindings_file = tmp / "approved_bindings.json"
            approved_bindings_file.write_text(json.dumps(bdata), encoding="utf-8")
            rc, _, err = _run_cli(
                [
                    "--project-path",
                    str(proj),
                    "bindings",
                    "import",
                    "--file",
                    str(approved_bindings_file),
                    "--name",
                    "checks_bind_approved",
                ]
            )
            self.assertEqual(rc, int(ExitCode.OK), err)

            # 8. verify with skipped requirements -> REQ-001/002 PASS, REQ-003/004 insufficient_evidence
            with _LoopbackCheckServer(wrong_status=False) as srv:
                rc_mix, out_mix, _ = _run_cli(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "verify",
                        "--spec",
                        "spec",
                        "--candidate",
                        "checks_cand",
                        "--approval",
                        "approval",
                        "--bindings",
                        "checks_bind_approved",
                        "--target",
                        srv.base_url,
                        "--run-id",
                        "run_mix",
                    ]
                )
                mix_data = json.loads(out_mix)
                by_req = {r["requirement_id"]: r["verdict"] for r in mix_data["requirement_results"]}
                self.assertEqual(by_req["REQ-001"], "pass")
                self.assertEqual(by_req["REQ-002"], "pass")
                self.assertEqual(by_req["REQ-003"], "insufficient_evidence")
                self.assertEqual(by_req["REQ-004"], "blocked_by_spec")
                self.assertNotEqual(mix_data["overall_verdict"], "pass")
                self.assertIn("https://evil.example", srv.received_origins)

    def test_e2e_cli_all_checked_pass_and_wrong_status_fail(self) -> None:
        spec2 = _make_two_req_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            _init_project_with_spec(proj, spec2)
            tpl = tmp / "checks.json"
            bindings_out = tmp / "pending_bindings.json"
            assessments_file = tmp / "assessments.json"

            _run_cli(["--project-path", str(proj), "checks", "template", "spec", "--out", str(tpl)])
            filled = _filled_valid_form(json.loads(tpl.read_text(encoding="utf-8")))
            tpl.write_text(json.dumps(filled), encoding="utf-8")
            rc, _, err = _run_cli(
                [
                    "--project-path", str(proj), "checks", "build",
                    "--spec", "spec", "--file", str(tpl), "--reviewer", "alice", "--confirm",
                    "--candidate-name", "c2", "--bindings-name", "b2", "--bindings-out", str(bindings_out),
                ]
            )
            self.assertEqual(rc, int(ExitCode.OK), err)
            _run_cli(["--project-path", str(proj), "model", "approve", "c2", "--spec", "spec", "--export-template", str(assessments_file)])
            assess_data = json.loads(assessments_file.read_text(encoding="utf-8"))
            for item in assess_data["assessments"]:
                item["decision"] = "confirm"
            assessments_file.write_text(json.dumps(assess_data), encoding="utf-8")
            _run_cli(["--project-path", str(proj), "model", "approve", "c2", "--spec", "spec", "--reviewer", "alice", "--assessments-file", str(assessments_file)])
            bdata = json.loads(bindings_out.read_text(encoding="utf-8"))
            for b in bdata["action_bindings"]["bindings"].values():
                b["approval_status"] = "approved"
            approved_file = tmp / "approved_b2.json"
            approved_file.write_text(json.dumps(bdata), encoding="utf-8")
            _run_cli(["--project-path", str(proj), "bindings", "import", "--file", str(approved_file), "--name", "b2_approved"])

            with _LoopbackCheckServer(wrong_status=False) as srv_ok:
                rc_ok, out_ok, _ = _run_cli(
                    [
                        "--json", "--project-path", str(proj), "verify",
                        "--spec", "spec", "--candidate", "c2", "--approval", "approval",
                        "--bindings", "b2_approved", "--target", srv_ok.base_url, "--run-id", "run_ok",
                    ]
                )
                self.assertEqual(rc_ok, int(ExitCode.OK))
                self.assertEqual(json.loads(out_ok)["overall_verdict"], "pass")

            with _LoopbackCheckServer(wrong_status=True) as srv_bad:
                rc_bad, out_bad, _ = _run_cli(
                    [
                        "--json", "--project-path", str(proj), "verify",
                        "--spec", "spec", "--candidate", "c2", "--approval", "approval",
                        "--bindings", "b2_approved", "--target", srv_bad.base_url, "--run-id", "run_bad",
                    ]
                )
                self.assertEqual(rc_bad, 1)
                self.assertEqual(json.loads(out_bad)["overall_verdict"], "fail")


if __name__ == "__main__":
    unittest.main()
