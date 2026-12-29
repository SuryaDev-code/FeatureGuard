"""M24.0b integration tests: approved stateless models through VerificationService."""

from dataclasses import replace
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest

from featureguard.cli import main
from featureguard.oracle.models import OracleVerdictKind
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
from featureguard.services import ModelReviewService, ProjectService, VerificationService
from featureguard.services.serialization import (
    DOMAIN_SERIALIZATION_VERSION,
    serialize_enrichment_result,
    serialize_spec,
)
from featureguard.stateflow import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    ExpectedStatusSpec,
    StateModel,
    StateTransition,
)
from featureguard.stateflow.canonical import canonical_state_model_sha256
from featureguard.stateflow.enrichment import (
    CandidateLifecycleState,
    ProposalOrigin,
    SemanticSupportStatus,
    StateModelEnrichmentResult,
    compute_approval_fingerprint,
    compute_limits_fingerprint,
    compute_support_assessments_sha256,
    reconcile_element_assessments,
)
from featureguard.stateflow.validator import validate_state_model


def _ref(req_id: str, claim_ref: str) -> ClaimSourceRef:
    return ClaimSourceRef(req_id, claim_ref, ProvenanceKind.EXPLICIT)


class _StatelessLoopbackServer:
    """In-process loopback HTTP server for M24.0b stateless verification tests."""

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

    def __enter__(self) -> "_StatelessLoopbackServer":
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2)


def _make_two_req_spec() -> tuple[str, ExpectedBehaviourSpec]:
    text = (
        "REQ-001: GET /api/health returns 200.\n"
        "REQ-002: Non-loopback Origin header returns 403."
    )
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    s1 = SourceSpan(9, 36, 1, 1, text[9:36])
    s2_start = text.index("Non-loopback")
    s2_end = s2_start + len("Non-loopback Origin header returns 403.")
    s2 = SourceSpan(s2_start, s2_end, 2, 2, text[s2_start:s2_end])
    r2_act_start = text.index("Non-loopback")
    r2_act_end = r2_act_start + len("Non-loopback Origin header")
    r2_out_start = text.index("returns 403")
    r2_out_end = r2_out_start + len("returns 403")
    req1 = AtomicRequirement(
        requirement_id="REQ-001",
        title="Health",
        actor=None,
        preconditions=(),
        action=ProvenancedClaim(
            "GET /api/health",
            ProvenanceKind.EXPLICIT,
            SourceSpan(9, 24, 1, 1, text[9:24]),
        ),
        expected_outcomes=(
            ProvenancedClaim(
                "returns 200",
                ProvenanceKind.EXPLICIT,
                SourceSpan(25, 36, 1, 1, text[25:36]),
            ),
        ),
        constraints=(),
        invariants=(),
        source_span=s1,
        status=RequirementStatus.CLEAR,
    )
    req2 = AtomicRequirement(
        requirement_id="REQ-002",
        title="Origin check",
        actor=None,
        preconditions=(),
        action=ProvenancedClaim(
            "Non-loopback Origin header",
            ProvenanceKind.EXPLICIT,
            SourceSpan(r2_act_start, r2_act_end, 2, 2, text[r2_act_start:r2_act_end]),
        ),
        expected_outcomes=(
            ProvenancedClaim(
                "returns 403",
                ProvenanceKind.EXPLICIT,
                SourceSpan(r2_out_start, r2_out_end, 2, 2, text[r2_out_start:r2_out_end]),
            ),
        ),
        constraints=(),
        invariants=(),
        source_span=s2,
        status=RequirementStatus.CLEAR,
    )
    return text, ExpectedBehaviourSpec("spec-m24b", digest, digest, (req1, req2))


def _prepare_project(
    proj: Path,
    spec: ExpectedBehaviourSpec,
    model: StateModel,
    bindings: list[ActionBinding],
    *,
    candidate_id: str = "CAND-m24b-1",
) -> None:
    handle = ProjectService().create_project(proj, "StatelessM24b")
    save_artifact(
        proj,
        ArtifactCategory.REQUIREMENTS,
        "spec",
        serialize_spec(spec),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        overwrite=True,
    )
    limits = handle.config.stateflow_limits
    val = validate_state_model(model, spec=spec, limits=limits)
    assert val.is_valid
    raw_assessments = reconcile_element_assessments(model, ())
    fp = compute_approval_fingerprint(
        canonical_model_sha256=canonical_state_model_sha256(model),
        support_assessments_sha256=compute_support_assessments_sha256(raw_assessments),
        spec_id=spec.spec_id,
        original_text_sha256=spec.original_text_sha256,
        normalized_text_sha256=spec.normalized_text_sha256,
        candidate_id=candidate_id,
        candidate_version=1,
        limits_fingerprint=compute_limits_fingerprint(limits),
    )
    cand = StateModelEnrichmentResult(
        candidate_id=candidate_id,
        parent_candidate_id=None,
        candidate_version=1,
        lifecycle_state=CandidateLifecycleState.AWAITING_REVIEW,
        model=model,
        validation=val,
        element_assessments=raw_assessments,
        approval_fingerprint=fp,
    )
    save_artifact(
        proj,
        ArtifactCategory.MODELS,
        "candidate_model",
        serialize_enrichment_result(cand),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        overwrite=True,
    )
    confirmed = tuple(
        replace(
            a,
            proposal_origin=ProposalOrigin.USER_AUTHORED,
            semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
            support_explanation="Confirmed for M24.0b test.",
        )
        for a in raw_assessments
    )
    ModelReviewService().approve_candidate(
        proj,
        "candidate_model",
        spec_name="spec",
        approval_name="approval",
        approved=True,
        reviewer_id="alice",
        reviewed_assessments=confirmed,
        overwrite=True,
    )
    ModelReviewService().save_bindings(
        proj,
        {b.transition_id: b for b in bindings},
        bindings_name="bindings",
        overwrite=True,
    )


class TestM24StatelessVerificationService(unittest.TestCase):
    """End-to-end VerificationService tests for approved stateless models."""

    def test_stateless_pass_and_wrong_status_fail(self) -> None:
        _, spec = _make_two_req_spec()
        model = StateModel(
            model_id="SM-m24b-ok",
            spec_id=spec.spec_id,
            entities=(),
            variables=(),
            transitions=(
                StateTransition(
                    "T-health",
                    "Health",
                    None,
                    _ref("REQ-001", "action"),
                    expected_statuses=(ExpectedStatusSpec(200, _ref("REQ-001", "expected_outcomes[0]")),),
                ),
                StateTransition(
                    "T-origin",
                    "Origin rejected",
                    None,
                    _ref("REQ-002", "action"),
                    expected_statuses=(ExpectedStatusSpec(403, _ref("REQ-002", "expected_outcomes[0]")),),
                ),
            ),
        )
        bindings = [
            ActionBinding(
                transition_id="T-health",
                method="GET",
                path_template="/api/health",
                approval_status=BindingApprovalStatus.APPROVED,
                origin=BindingOrigin.USER_EXPLICIT,
            ),
            ActionBinding(
                transition_id="T-origin",
                method="GET",
                path_template="/api/health",
                headers={"Origin": "https://evil.example"},
                approval_status=BindingApprovalStatus.APPROVED,
                origin=BindingOrigin.USER_EXPLICIT,
            ),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            proj = Path(tmpdir) / "proj"
            _prepare_project(proj, spec, model, bindings)
            ver_svc = VerificationService()

            with _StatelessLoopbackServer(wrong_status=False) as srv:
                res_ok = ver_svc.run_verification(
                    proj,
                    spec_name="spec",
                    candidate_name="candidate_model",
                    approval_name="approval",
                    bindings_name="bindings",
                    target_base_url=srv.base_url,
                    allow_loopback=True,
                    run_name="run_ok",
                )
            self.assertEqual(res_ok.status, WorkflowStatus.COMPLETED)
            assert res_ok.verification_report is not None
            self.assertEqual(res_ok.verification_report.overall_verdict, OracleVerdictKind.PASS)
            self.assertIn("https://evil.example", srv.received_origins)

            with _StatelessLoopbackServer(wrong_status=True) as srv_bad:
                res_fail = ver_svc.run_verification(
                    proj,
                    spec_name="spec",
                    candidate_name="candidate_model",
                    approval_name="approval",
                    bindings_name="bindings",
                    target_base_url=srv_bad.base_url,
                    allow_loopback=True,
                    run_name="run_fail",
                )
            self.assertEqual(res_fail.status, WorkflowStatus.COMPLETED)
            assert res_fail.verification_report is not None
            self.assertEqual(res_fail.verification_report.overall_verdict, OracleVerdictKind.FAIL)

    def test_stateless_missing_binding_is_blocked_without_verdict(self) -> None:
        _, spec = _make_two_req_spec()
        model = StateModel(
            model_id="SM-m24b-miss",
            spec_id=spec.spec_id,
            entities=(),
            variables=(),
            transitions=(
                StateTransition(
                    "T-health",
                    "Health",
                    None,
                    _ref("REQ-001", "action"),
                    expected_statuses=(ExpectedStatusSpec(200, _ref("REQ-001", "expected_outcomes[0]")),),
                ),
                StateTransition(
                    "T-origin",
                    "Origin rejected",
                    None,
                    _ref("REQ-002", "action"),
                    expected_statuses=(ExpectedStatusSpec(403, _ref("REQ-002", "expected_outcomes[0]")),),
                ),
            ),
        )
        bindings = [
            ActionBinding(
                transition_id="T-health",
                method="GET",
                path_template="/api/health",
                approval_status=BindingApprovalStatus.APPROVED,
                origin=BindingOrigin.USER_EXPLICIT,
            ),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            proj = Path(tmpdir) / "proj"
            _prepare_project(proj, spec, model, bindings)
            with _StatelessLoopbackServer(wrong_status=False) as srv:
                res = VerificationService().run_verification(
                    proj,
                    spec_name="spec",
                    candidate_name="candidate_model",
                    approval_name="approval",
                    bindings_name="bindings",
                    target_base_url=srv.base_url,
                    allow_loopback=True,
                    run_name="run_miss",
                )
            self.assertEqual(res.status, WorkflowStatus.AWAITING_MISSING_BINDINGS)
            self.assertIsNone(res.verification_report)

    def test_skeleton_model_remains_blocked(self) -> None:
        _, spec = _make_two_req_spec()
        model = StateModel(
            model_id="SM-m24b-skel",
            spec_id=spec.spec_id,
            entities=(),
            variables=(),
            transitions=(
                StateTransition("T-health", "Health", None, _ref("REQ-001", "action")),
            ),
        )
        bindings = [
            ActionBinding(
                transition_id="T-health",
                method="GET",
                path_template="/api/health",
                approval_status=BindingApprovalStatus.APPROVED,
                origin=BindingOrigin.USER_EXPLICIT,
            ),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            proj = Path(tmpdir) / "proj"
            _prepare_project(proj, spec, model, bindings)
            with _StatelessLoopbackServer(wrong_status=False) as srv:
                res = VerificationService().run_verification(
                    proj,
                    spec_name="spec",
                    candidate_name="candidate_model",
                    approval_name="approval",
                    bindings_name="bindings",
                    target_base_url=srv.base_url,
                    allow_loopback=True,
                    run_name="run_skel",
                )
            self.assertEqual(res.status, WorkflowStatus.AWAITING_MODEL_ENRICHMENT)
            self.assertIn("SKELETON_MODEL_NO_TYPED_STATE", {d.code for d in res.diagnostics})
            self.assertIsNone(res.verification_report)

    def test_mixed_model_unchecked_requirement_is_not_pass(self) -> None:
        _, spec = _make_two_req_spec()
        model = StateModel(
            model_id="SM-m24b-mixed",
            spec_id=spec.spec_id,
            entities=(),
            variables=(),
            transitions=(
                StateTransition(
                    "T-health",
                    "Health",
                    None,
                    _ref("REQ-001", "action"),
                    expected_statuses=(ExpectedStatusSpec(200, _ref("REQ-001", "expected_outcomes[0]")),),
                ),
                # REQ-002 has NO expected_statuses -> not eligible for stateless authoritative scenario
                StateTransition("T-origin", "Origin check", None, _ref("REQ-002", "action")),
            ),
        )
        bindings = [
            ActionBinding(
                transition_id="T-health",
                method="GET",
                path_template="/api/health",
                approval_status=BindingApprovalStatus.APPROVED,
                origin=BindingOrigin.USER_EXPLICIT,
            ),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            proj = Path(tmpdir) / "proj"
            _prepare_project(proj, spec, model, bindings)
            with _StatelessLoopbackServer(wrong_status=False) as srv:
                out_cli = io.StringIO()
                code = main(
                    [
                        "--project-path",
                        str(proj),
                        "verify",
                        "--spec",
                        "spec",
                        "--candidate",
                        "candidate_model",
                        "--approval",
                        "approval",
                        "--bindings",
                        "bindings",
                        "--target",
                        srv.base_url,
                        "--run-id",
                        "run_mixed",
                    ],
                    stdout=out_cli,
                    stderr=io.StringIO(),
                )
                cli_text = out_cli.getvalue()
                self.assertEqual(code, 1)
                self.assertIn("Overall Verdict: insufficient_evidence", cli_text)
                self.assertIn("REQ-001: IMPLEMENTED (M4 verdict=pass)", cli_text)
                self.assertIn("REQ-002: UNVERIFIED (M4 verdict=insufficient_evidence)", cli_text)
                res = VerificationService().run_verification(
                    proj,
                    spec_name="spec",
                    candidate_name="candidate_model",
                    approval_name="approval",
                    bindings_name="bindings",
                    target_base_url=srv.base_url,
                    allow_loopback=True,
                    run_name="run_mixed_svc",
                )
            assert res.verification_report is not None
            self.assertEqual(
                res.verification_report.overall_verdict,
                OracleVerdictKind.INSUFFICIENT_EVIDENCE,
            )
            by_req = {r.requirement_id: r for r in res.verification_report.requirement_results}
            self.assertEqual(by_req["REQ-001"].verdict, OracleVerdictKind.PASS)
            self.assertNotEqual(by_req["REQ-002"].verdict, OracleVerdictKind.PASS)


if __name__ == "__main__":
    unittest.main()
