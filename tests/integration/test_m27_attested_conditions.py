"""M27 tests: reviewer-attested conditions, Amendments A-D, and full CLI round trip."""

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest

from featureguard.cli import ExitCode, main
from featureguard.dashboard.app import _serialize_run_detail
from featureguard.oracle.models import OracleVerdictKind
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
    ProjectService,
    ReportService,
    VerificationService,
)
from pydantic import ValidationError

from featureguard.services.serialization import (
    DOMAIN_SERIALIZATION_VERSION,
    serialize_spec,
)
from featureguard.stateflow.canonical import (
    canonical_state_model_payload,
    canonical_state_model_sha256,
    compute_bound_request_sha256,
)
from featureguard.stateflow.enrichment_prompts import CandidateEnrichmentPayload
from featureguard.stateflow.models import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    ConstraintAttestation,
    ExpectedStatusSpec,
    InitialStateSetup,
    InitialValueSourceKind,
    InitialValueSpec,
    SetupStepBinding,
    StateModel,
    StateTransition,
)


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    rc = main(argv, stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


class _LoopbackServer:
    def __init__(self, *, status_code: int = 403) -> None:
        self._status_code = status_code
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                body = json.dumps({"detail": "forbidden" if outer._status_code == 403 else "error"}).encode()
                self.send_response(outer._status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        self._httpd = HTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._httpd.server_port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_LoopbackServer":
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2)


def _make_warden_spec() -> ExpectedBehaviourSpec:
    text = (
        "REQ-001: Only after a warden has logged in, a POST to /api/approve/101 "
        "without a warden session is refused with 403."
    )
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()

    def _sp(needle: str) -> SourceSpan:
        s = text.index(needle)
        return SourceSpan(s, s + len(needle), 1, 1, needle)

    req = AtomicRequirement(
        requirement_id="REQ-001",
        title="Approve requires warden login",
        actor=None,
        preconditions=(
            ProvenancedClaim(
                "Only after a warden has logged in",
                ProvenanceKind.EXPLICIT,
                _sp("Only after a warden has logged in"),
            ),
        ),
        action=ProvenancedClaim(
            "POST to /api/approve/101",
            ProvenanceKind.EXPLICIT,
            _sp("POST to /api/approve/101"),
        ),
        expected_outcomes=(
            ProvenancedClaim(
                "refused with 403",
                ProvenanceKind.EXPLICIT,
                _sp("refused with 403"),
            ),
        ),
        constraints=(
            ProvenancedClaim(
                "without a warden session",
                ProvenanceKind.EXPLICIT,
                _sp("without a warden session"),
            ),
        ),
        invariants=(),
        source_span=_sp(text),
        status=RequirementStatus.CLEAR,
    )
    return ExpectedBehaviourSpec("spec-m27", digest, digest, (req,))


def _setup_project(proj: Path, spec: ExpectedBehaviourSpec) -> None:
    ProjectService().create_project(proj, "M27Proj")
    save_artifact(
        proj,
        ArtifactCategory.REQUIREMENTS,
        "spec",
        serialize_spec(spec),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        overwrite=True,
    )


def _approve_and_import(
    proj: Path,
    tmp: Path,
    cand_name: str,
    bindings_out: Path,
    approved_bindings_name: str,
    *,
    reviewer: str = "alice",
    mutate_bindings: object | None = None,
) -> dict:
    assess_file = tmp / f"assess_{cand_name}.json"
    rc, _, err = _run_cli(
        [
            "--project-path", str(proj), "model", "approve", cand_name,
            "--spec", "spec", "--export-template", str(assess_file),
        ]
    )
    assert rc == 0, err
    assess_data = json.loads(assess_file.read_text(encoding="utf-8"))
    for item in assess_data["assessments"]:
        item["decision"] = "confirm"
    assess_file.write_text(json.dumps(assess_data), encoding="utf-8")

    rc, _, err = _run_cli(
        [
            "--project-path", str(proj), "model", "approve", cand_name,
            "--spec", "spec", "--reviewer", reviewer, "--assessments-file", str(assess_file),
        ]
    )
    assert rc == 0, err

    bdata = json.loads(bindings_out.read_text(encoding="utf-8"))
    for b in bdata["action_bindings"]["bindings"].values():
        b["approval_status"] = "approved"
    if mutate_bindings is not None:
        mutate_bindings(bdata["action_bindings"]["bindings"])  # type: ignore[operator]
    b_app = tmp / f"approved_{approved_bindings_name}.json"
    b_app.write_text(json.dumps(bdata), encoding="utf-8")
    rc, _, err = _run_cli(
        [
            "--project-path", str(proj), "bindings", "import",
            "--file", str(b_app), "--name", approved_bindings_name,
        ]
    )
    assert rc == 0, err
    return assess_data


class TestM27AttestedConditions(unittest.TestCase):
    """Tests for M27 reviewer-attested conditions and Amendments A-D."""

    def test_constraint_attestation_validation_rules(self) -> None:
        sha = "a" * 64
        # Valid: constraints[0] and preconditions[0]
        ConstraintAttestation(
            claim_ref="constraints[0]",
            source_claim=ClaimSourceRef("REQ-001", "constraints[0]", ProvenanceKind.EXPLICIT),
            request_sha256=sha,
        )
        ConstraintAttestation(
            claim_ref="preconditions[0]",
            source_claim=ClaimSourceRef("REQ-001", "preconditions[0]", ProvenanceKind.EXPLICIT),
            request_sha256=sha,
        )
        # Rejected claim_refs
        for bad_ref in ("expected_outcomes[0]", "action", "actor", "invariants[0]", "constraints[-1]"):
            with self.subTest(bad_ref=bad_ref):
                with self.assertRaises(ValueError):
                    ConstraintAttestation(
                        claim_ref=bad_ref,
                        source_claim=ClaimSourceRef("REQ-001", bad_ref, ProvenanceKind.EXPLICIT),
                        request_sha256=sha,
                    )
        # Rejected provenance
        with self.assertRaises(ValueError):
            ConstraintAttestation(
                claim_ref="constraints[0]",
                source_claim=ClaimSourceRef("REQ-001", "constraints[0]", ProvenanceKind.INFERRED),
                request_sha256=sha,
            )
        # Rejected SHA-256
        with self.assertRaises(ValueError):
            ConstraintAttestation(
                claim_ref="constraints[0]",
                source_claim=ClaimSourceRef("REQ-001", "constraints[0]", ProvenanceKind.EXPLICIT),
                request_sha256="not-a-sha",
            )

    def test_empty_attestations_omit_field_in_serialization(self) -> None:
        model = StateModel(
            model_id="SM-compat",
            spec_id="spec-m27",
            entities=(),
            variables=(),
            transitions=(
                StateTransition(
                    "T-1", "Check", None,
                    ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT),
                    expected_statuses=(
                        ExpectedStatusSpec(403, ClaimSourceRef("REQ-001", "expected_outcomes[0]", ProvenanceKind.EXPLICIT)),
                    ),
                ),
            ),
        )
        ser = canonical_state_model_payload(model)
        self.assertNotIn("constraint_attestations", ser["transitions"][0])
        h1 = canonical_state_model_sha256(model)
        self.assertEqual(len(h1), 64)

    def test_bound_request_sha256_sensitive_to_every_field(self) -> None:
        base_binding = ActionBinding(
            transition_id="T-REQ-001",
            method="POST",
            path_template="/api/approve/101",
            query_params={"action": "REJECTED"},
            headers={"X-Test": "1"},
            body_template={"note": "x"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
            env_refs={"TOKEN": "env:API_TOKEN"},
            non_secret_env_refs=("env:FLAG",),
        )
        base = compute_bound_request_sha256(base_binding, None)
        variants = [
            compute_bound_request_sha256(ActionBinding(transition_id="T-REQ-001", method="GET", path_template="/api/approve/101", query_params={"action": "REJECTED"}, headers={"X-Test": "1"}, body_template={"note": "x"}, origin=BindingOrigin.USER_EXPLICIT, approval_status=BindingApprovalStatus.APPROVED, env_refs={"TOKEN": "env:API_TOKEN"}, non_secret_env_refs=("env:FLAG",)), None),
            compute_bound_request_sha256(ActionBinding(transition_id="T-REQ-001", method="POST", path_template="/api/approve/102", query_params={"action": "REJECTED"}, headers={"X-Test": "1"}, body_template={"note": "x"}, origin=BindingOrigin.USER_EXPLICIT, approval_status=BindingApprovalStatus.APPROVED, env_refs={"TOKEN": "env:API_TOKEN"}, non_secret_env_refs=("env:FLAG",)), None),
            compute_bound_request_sha256(ActionBinding(transition_id="T-REQ-001", method="POST", path_template="/api/approve/101", query_params={"action": "APPROVED"}, headers={"X-Test": "1"}, body_template={"note": "x"}, origin=BindingOrigin.USER_EXPLICIT, approval_status=BindingApprovalStatus.APPROVED, env_refs={"TOKEN": "env:API_TOKEN"}, non_secret_env_refs=("env:FLAG",)), None),
            compute_bound_request_sha256(ActionBinding(transition_id="T-REQ-001", method="POST", path_template="/api/approve/101", query_params={"action": "REJECTED"}, headers={"X-Test": "2"}, body_template={"note": "x"}, origin=BindingOrigin.USER_EXPLICIT, approval_status=BindingApprovalStatus.APPROVED, env_refs={"TOKEN": "env:API_TOKEN"}, non_secret_env_refs=("env:FLAG",)), None),
            compute_bound_request_sha256(ActionBinding(transition_id="T-REQ-001", method="POST", path_template="/api/approve/101", query_params={"action": "REJECTED"}, headers={"X-Test": "1"}, body_template={"note": "y"}, origin=BindingOrigin.USER_EXPLICIT, approval_status=BindingApprovalStatus.APPROVED, env_refs={"TOKEN": "env:API_TOKEN"}, non_secret_env_refs=("env:FLAG",)), None),
            compute_bound_request_sha256(ActionBinding(transition_id="T-REQ-001", method="POST", path_template="/api/approve/101", query_params={"action": "REJECTED"}, headers={"X-Test": "1"}, body_template={"note": "x"}, origin=BindingOrigin.USER_EXPLICIT, approval_status=BindingApprovalStatus.APPROVED, env_refs={"TOKEN": "env:OTHER"}, non_secret_env_refs=("env:FLAG",)), None),
            compute_bound_request_sha256(base_binding, None, env_refs={"EXTRA": "env:EXTRA"}),
            compute_bound_request_sha256(base_binding, None, non_secret_env_refs=("env:EXTRA",)),
            compute_bound_request_sha256(base_binding, InitialStateSetup("s1", setup_steps=(SetupStepBinding("st1", "POST", "/seed"),))),
            compute_bound_request_sha256(base_binding, InitialStateSetup("s2", initial_values=(InitialValueSpec("V.x", 1, InitialValueSourceKind.SETUP_FIXTURE, fixture_id="f1"),))),
        ]
        for idx, h in enumerate(variants):
            self.assertNotEqual(h, base, f"Variant {idx} produced same hash!")

    def test_ai_enrichment_rejects_constraint_attestations(self) -> None:
        with self.assertRaises(ValidationError):
            CandidateEnrichmentPayload.model_validate(
                {
                    "entities": [],
                    "variables": [],
                    "transitions": [],
                    "invariants": [],
                    "gaps": [],
                    "constraint_attestations": [],
                }
            )

    def test_amendment_a_unattested_precondition_and_constraint_return_not_evaluable(self) -> None:
        spec = _make_warden_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            _setup_project(proj, spec)
            tpl = tmp / "checks.json"
            bout = tmp / "pending.json"

            rc, _, err = _run_cli(["--project-path", str(proj), "checks", "template", "spec", "--out", str(tpl)])
            self.assertEqual(rc, int(ExitCode.OK), err)
            form = json.loads(tpl.read_text(encoding="utf-8"))
            entry = form["checks"][0]
            # Amendment D: attested defaults to False for every condition
            self.assertEqual(len(entry["conditions"]), 2)
            for cond in entry["conditions"]:
                self.assertIs(cond["attested"], False)
                self.assertTrue(cond["text"])

            entry["decision"] = "check"
            entry["outcome_claim_ref"] = "expected_outcomes[0]"
            entry["method"] = "POST"
            entry["path"] = "/api/approve/101"
            entry["query"] = {"action": "REJECTED"}
            entry["expected_status"] = 403
            tpl.write_text(json.dumps(form), encoding="utf-8")

            rc, _, err = _run_cli(
                [
                    "--project-path", str(proj), "checks", "build",
                    "--spec", "spec", "--file", str(tpl), "--reviewer", "alice", "--confirm",
                    "--candidate-name", "c_unatt", "--bindings-name", "b_unatt", "--bindings-out", str(bout),
                ]
            )
            self.assertEqual(rc, int(ExitCode.OK), err)
            _approve_and_import(proj, tmp, "c_unatt", bout, "b_unatt_app")

            with _LoopbackServer(status_code=403) as srv:
                rc_v, out_v, _ = _run_cli(
                    [
                        "--json", "--project-path", str(proj), "verify",
                        "--spec", "spec", "--candidate", "c_unatt", "--approval", "approval",
                        "--bindings", "b_unatt_app", "--target", srv.base_url, "--run-id", "run_unatt",
                    ]
                )
            self.assertNotEqual(rc_v, int(ExitCode.OK))
            vjson = json.loads(out_v)
            # Must NOT be a false PASS!
            self.assertEqual(vjson["overall_verdict"], "not_evaluable")

    def test_full_round_trip_attested_pass_mismatch_and_fail(self) -> None:
        spec = _make_warden_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            _setup_project(proj, spec)
            tpl = tmp / "checks.json"
            bout = tmp / "pending.json"

            _run_cli(["--project-path", str(proj), "checks", "template", "spec", "--out", str(tpl)])
            form = json.loads(tpl.read_text(encoding="utf-8"))
            entry = form["checks"][0]
            entry["decision"] = "check"
            entry["outcome_claim_ref"] = "expected_outcomes[0]"
            entry["method"] = "POST"
            entry["path"] = "/api/approve/101"
            entry["query"] = {"action": "REJECTED"}
            entry["expected_status"] = 403
            for cond in entry["conditions"]:
                cond["attested"] = True
                cond["rationale"] = "No session cookie or auth header configured."
            tpl.write_text(json.dumps(form), encoding="utf-8")

            rc, _, err = _run_cli(
                [
                    "--project-path", str(proj), "checks", "build",
                    "--spec", "spec", "--file", str(tpl), "--reviewer", "alice", "--confirm",
                    "--candidate-name", "c_att", "--bindings-name", "b_att", "--bindings-out", str(bout),
                ]
            )
            self.assertEqual(rc, int(ExitCode.OK), err)
            assess_data = _approve_and_import(proj, tmp, "c_att", bout, "b_att_app", reviewer="alice")

            # Amendment B: model approve export includes claim_text and exact request
            att_items = [a for a in assess_data["assessments"] if a["element_kind"] == "constraint_attestation"]
            self.assertEqual(len(att_items), 2)
            for ai in att_items:
                self.assertIn("attestation", ai)
                self.assertTrue(ai["attestation"]["claim_text"])
                self.assertEqual(ai["attestation"]["request"]["method"], "POST")
                self.assertEqual(ai["attestation"]["request"]["path"], "/api/approve/101")
                self.assertEqual(ai["attestation"]["request"]["query"], {"action": "REJECTED"})

            # 1. Matching request + passing status -> PASS, with explicit label on every surface
            expected_label = "confirmed by reviewer alice, not verified by SpecTrace"
            with _LoopbackServer(status_code=403) as srv:
                rc_ok, out_ok, _ = _run_cli(
                    [
                        "--project-path", str(proj), "verify",
                        "--spec", "spec", "--candidate", "c_att", "--approval", "approval",
                        "--bindings", "b_att_app", "--target", srv.base_url, "--run-id", "run_att_ok",
                    ]
                )
            self.assertEqual(rc_ok, int(ExitCode.OK), out_ok)
            self.assertIn("Overall Verdict: pass", out_ok)
            self.assertIn(expected_label, out_ok)

            # Report export (Markdown + JSON)
            rep_svc = ReportService()
            _, md = rep_svc.export_run_markdown(proj, "run_att_ok")
            self.assertIn(expected_label, md)
            self.assertIn("Attested Condition", md)

            # Stored run + Dashboard serialization
            rec = VerificationService().load_run(proj, "run_att_ok")
            assert rec.verification_report is not None
            self.assertEqual(rec.verification_report.overall_verdict, OracleVerdictKind.PASS)
            dash = _serialize_run_detail("run_att_ok", rec)
            self.assertEqual(len(dash["requirements"][0]["attested_conditions"]), 2)
            self.assertEqual(dash["requirements"][0]["attested_conditions"][0]["status_label"], expected_label)

            # 2. Mutate binding header after approval -> attestation ignored -> not_evaluable
            bdata = json.loads(bout.read_text(encoding="utf-8"))
            for b in bdata["action_bindings"]["bindings"].values():
                b["approval_status"] = "approved"
                b["headers"] = {"X-Tampered": "1"}
            b_tampered = tmp / "b_tampered.json"
            b_tampered.write_text(json.dumps(bdata), encoding="utf-8")
            _run_cli(["--project-path", str(proj), "bindings", "import", "--file", str(b_tampered), "--name", "b_att_tampered"])
            with _LoopbackServer(status_code=403) as srv:
                rc_mis, out_mis, _ = _run_cli(
                    [
                        "--json", "--project-path", str(proj), "verify",
                        "--spec", "spec", "--candidate", "c_att", "--approval", "approval",
                        "--bindings", "b_att_tampered", "--target", srv.base_url, "--run-id", "run_att_mis",
                    ]
                )
            self.assertNotEqual(rc_mis, int(ExitCode.OK))
            mis_json = json.loads(out_mis)
            self.assertEqual(mis_json["overall_verdict"], "not_evaluable")
            self.assertIn("ATTESTATION_REQUEST_MISMATCH", {d["code"] for d in mis_json["diagnostics"]})

            # 3. Failing status assertion + approved attestation -> still FAIL (MISSING)
            with _LoopbackServer(status_code=500) as srv:
                rc_fail, out_fail, _ = _run_cli(
                    [
                        "--json", "--project-path", str(proj), "verify",
                        "--spec", "spec", "--candidate", "c_att", "--approval", "approval",
                        "--bindings", "b_att_app", "--target", srv.base_url, "--run-id", "run_att_fail",
                    ]
                )
            self.assertNotEqual(rc_fail, int(ExitCode.OK))
            fail_json = json.loads(out_fail)
            self.assertEqual(fail_json["overall_verdict"], "fail")
            self.assertEqual(fail_json["requirement_results"][0]["implementation_status"], "missing")


if __name__ == "__main__":
    unittest.main()
