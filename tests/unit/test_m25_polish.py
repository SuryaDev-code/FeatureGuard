"""M25 polish regression tests (one test per fix 1-8)."""

from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from featureguard.cli import ExitCode, main
from featureguard.oracle.models import (
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.orchestrator import OrchestrationDiagnostic, WorkflowStatus
from featureguard.project import ArtifactCategory, artifact_exists, save_artifact
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.services import (
    ModelReviewService,
    ProjectService,
    ReportService,
)
from featureguard.services.models import RunRecord
from featureguard.services.serialization import (
    DOMAIN_SERIALIZATION_VERSION,
    serialize_run_record,
    serialize_spec,
)
from featureguard.stateflow.validator import ValidationIssueSeverity


def _run_cli(argv: list[str], **kwargs: object) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    code = main(argv, stdout=out, stderr=err, **kwargs)  # type: ignore[arg-type]
    return code, out.getvalue(), err.getvalue()


def _make_spec(text: str = "REQ-001: GET /api/health returns 200.") -> ExpectedBehaviourSpec:
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    span = SourceSpan(0, len(text), 1, 1, text)
    req = AtomicRequirement(
        "REQ-001",
        "Health",
        None,
        (),
        ProvenancedClaim("GET /api/health", ProvenanceKind.EXPLICIT, span),
        (ProvenancedClaim("returns 200", ProvenanceKind.EXPLICIT, span),),
        (),
        (),
        span,
        RequirementStatus.CLEAR,
    )
    return ExpectedBehaviourSpec("spec-m25", digest, digest, (req,))


def _init_proj_with_spec(proj: Path, spec: ExpectedBehaviourSpec) -> None:
    ProjectService().create_project(proj, "M25Proj")
    save_artifact(
        proj,
        ArtifactCategory.REQUIREMENTS,
        "spec",
        serialize_spec(spec),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        overwrite=True,
    )


def _filled_form(proj: Path, tpl_path: Path) -> Path:
    rc, _, err = _run_cli(
        ["--project-path", str(proj), "checks", "template", "spec", "--out", str(tpl_path)]
    )
    assert rc == 0, err
    form = json.loads(tpl_path.read_text(encoding="utf-8"))
    for entry in form["checks"]:
        entry["decision"] = "check"
        entry["outcome_claim_ref"] = "expected_outcomes[0]"
        entry["method"] = "GET"
        entry["path"] = "/api/health"
        entry["expected_status"] = 200
    filled = tpl_path.with_name("filled_checks.json")
    filled.write_text(json.dumps(form), encoding="utf-8")
    return filled


def _make_run_record(spec: ExpectedBehaviourSpec, *, hashes: tuple[str, str] | None = None) -> RunRecord:
    eff_hashes = hashes if hashes is not None else (spec.original_text_sha256, spec.normalized_text_sha256)
    report = VerificationReport(
        report_id="RPT-m25",
        spec_id=spec.spec_id,
        original_text_sha256=eff_hashes[0],
        normalized_text_sha256=eff_hashes[1],
        run_id="run_m25",
        requirement_results=(
            RequirementVerificationResult(
                requirement_id="REQ-001",
                title="Health",
                spec_status=RequirementStatus.CLEAR,
                verdict=OracleVerdictKind.PASS,
                implementation_status=ImplementationStatus.IMPLEMENTED,
                authoritative_claim_count=1,
                non_authoritative_claim_count=0,
            ),
        ),
        global_invariant_results=(),
        overall_verdict=OracleVerdictKind.PASS,
        counts_by_verdict={OracleVerdictKind.PASS: 1},
    )
    diags = (
        OrchestrationDiagnostic("NON_AUTHORITATIVE_ELEMENT", ValidationIssueSeverity.INFO, "stateflow", message="Transition 'T-1' has no confirmed target StateEntity."),
        OrchestrationDiagnostic("NON_AUTHORITATIVE_ELEMENT", ValidationIssueSeverity.INFO, "stateflow", message="Transition 'T-1' has no confirmed target StateEntity."),
        OrchestrationDiagnostic("NON_AUTHORITATIVE_ELEMENT", ValidationIssueSeverity.INFO, "stateflow", message="Transition 'T-1' has no confirmed target StateEntity."),
        OrchestrationDiagnostic("OTHER_WARN", ValidationIssueSeverity.WARNING, "stateflow", message="Distinct warning."),
    )
    return RunRecord(
        workflow_id="run_m25",
        project_id="proj-m25",
        status=WorkflowStatus.COMPLETED,
        spec_id=spec.spec_id,
        spec_hashes=eff_hashes,
        candidate_id="CAND-1",
        candidate_version=1,
        verification_report=report,
        diagnostics=diags,
        recorded_at=datetime.now(timezone.utc),
    )


class TestM25Polish(unittest.TestCase):
    """Focused tests for each M25 polish fix."""

    def test_fix1_checks_build_missing_bindings_out_dir_writes_nothing(self) -> None:
        spec = _make_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            _init_proj_with_spec(proj, spec)
            filled = _filled_form(proj, tmp / "checks.json")
            missing_dir_out = tmp / "does_not_exist" / "pending.json"
            existing_file = tmp / "keep_me.txt"
            existing_file.write_text("keep", encoding="utf-8")

            rc, _, err = _run_cli(
                [
                    "--project-path", str(proj), "checks", "build",
                    "--spec", "spec", "--file", str(filled), "--reviewer", "alice", "--confirm",
                    "--candidate-name", "cand1", "--bindings-name", "bind1",
                    "--bindings-out", str(missing_dir_out),
                ]
            )
            self.assertNotEqual(rc, int(ExitCode.OK))
            self.assertIn("does not exist", err.lower())
            self.assertFalse(artifact_exists(proj, ArtifactCategory.MODELS, "cand1"))
            self.assertFalse(artifact_exists(proj, ArtifactCategory.BINDINGS, "bind1"))
            self.assertFalse(missing_dir_out.exists())
            self.assertTrue(existing_file.exists())

            # Simulate write failure on final write: candidate & bindings rolled back
            good_out = tmp / "pending.json"
            with patch(
                "featureguard.services.checks_service.write_atomic_json_file",
                side_effect=OSError("disk full"),
            ):
                with self.assertRaises(OSError):
                    from featureguard.services import StatelessChecksService

                    StatelessChecksService().build_checks(
                        proj,
                        spec_name="spec",
                        file_path=filled,
                        reviewer_id="alice",
                        confirm=True,
                        candidate_name="cand2",
                        bindings_name="bind2",
                        bindings_out=good_out,
                    )
            self.assertFalse(artifact_exists(proj, ArtifactCategory.MODELS, "cand2"))
            self.assertFalse(artifact_exists(proj, ArtifactCategory.BINDINGS, "bind2"))
            self.assertTrue(existing_file.exists())

    def test_fix2_checks_build_invalid_artifact_name_names_bad_field(self) -> None:
        spec = _make_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            _init_proj_with_spec(proj, spec)
            filled = _filled_form(proj, tmp / "checks.json")
            for bad_flag, bad_val, expected_field in (
                ("--candidate-name", "bad/name!", "candidate_name"),
                ("--bindings-name", "../bad", "bindings_name"),
            ):
                with self.subTest(field=expected_field):
                    args = [
                        "--project-path", str(proj), "checks", "build",
                        "--spec", "spec", "--file", str(filled), "--reviewer", "alice", "--confirm",
                        "--candidate-name", "good_cand", "--bindings-name", "good_bind",
                        "--bindings-out", str(tmp / "out.json"),
                    ]
                    idx = args.index(bad_flag)
                    args[idx + 1] = bad_val
                    rc, _, err = _run_cli(args)
                    self.assertNotEqual(rc, int(ExitCode.OK))
                    self.assertNotIn("Unexpected error", err)
                    self.assertIn(expected_field, err)

    def test_fix3_next_steps_real_approval_order_and_no_bindings_init(self) -> None:
        spec = _make_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            _init_proj_with_spec(proj, spec)
            filled = _filled_form(proj, tmp / "checks.json")
            bout = tmp / "pending_bindings.json"
            rc, out_b, err = _run_cli(
                [
                    "--project-path", str(proj), "checks", "build",
                    "--spec", "spec", "--file", str(filled), "--reviewer", "alice", "--confirm",
                    "--candidate-name", "cand", "--bindings-name", "bind",
                    "--bindings-out", str(bout),
                ]
            )
            self.assertEqual(rc, int(ExitCode.OK), err)
            self.assertIn("--export-template", out_b)
            self.assertIn("--assessments-file", out_b)
            self.assertIn("bindings import", out_b)
            self.assertIn("verify", out_b)

            # Approve model while pending bindings 'bind' already exist -> must NOT suggest bindings init
            af = tmp / "assess.json"
            _run_cli(["--project-path", str(proj), "model", "approve", "cand", "--spec", "spec", "--export-template", str(af)])
            ad = json.loads(af.read_text(encoding="utf-8"))
            for item in ad["assessments"]:
                item["decision"] = "confirm"
            af.write_text(json.dumps(ad), encoding="utf-8")
            rc_app, out_app, err_app = _run_cli(
                ["--project-path", str(proj), "model", "approve", "cand", "--spec", "spec", "--reviewer", "alice", "--assessments-file", str(af)]
            )
            self.assertEqual(rc_app, int(ExitCode.OK), err_app)
            self.assertNotIn("bindings init", out_app)
            self.assertIn("pending bindings", out_app.lower())

            # Check ModelReviewService.find_bindings_for_candidate
            found = ModelReviewService().find_bindings_for_candidate(proj, "cand")
            self.assertEqual(found, [("bind", "pending_approval")])

    def test_fix4_deduped_diagnostics_and_matching_severity_labels(self) -> None:
        spec = _make_spec()
        record = _make_run_record(spec)
        rep_svc = ReportService()
        md = rep_svc.render_run_markdown(record)
        self.assertIn("- [info] `stateflow`: `NON_AUTHORITATIVE_ELEMENT` - Transition 'T-1' has no confirmed target StateEntity. (x3)", md)
        self.assertIn("- [warning] `stateflow`: `OTHER_WARN` - Distinct warning.", md)
        self.assertEqual(md.count("Transition 'T-1' has no confirmed target StateEntity."), 1)

        from featureguard.services.report_service import dedupe_diagnostics

        deduped = dedupe_diagnostics(record.diagnostics)
        self.assertEqual(len(deduped), 2)
        self.assertEqual(deduped[0][1], 3)
        self.assertEqual(deduped[1][1], 1)

    def test_fix5_and_fix6_report_headings_and_matching_redacted_req_text(self) -> None:
        secret_text = "REQ-001: Bearer supersecrettoken123 returns 200."
        spec = _make_spec(secret_text)
        with tempfile.TemporaryDirectory() as tmpdir:
            proj = Path(tmpdir) / "proj"
            _init_proj_with_spec(proj, spec)

            rec_match = _make_run_record(spec)
            save_artifact(
                proj,
                ArtifactCategory.RUNS,
                "run_match",
                serialize_run_record(rec_match),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=True,
            )
            rep_svc = ReportService()
            _, md_match = rep_svc.export_run_markdown(proj, "run_match")
            self.assertIn("# SpecTrace Verification Report: run_m25", md_match)
            self.assertIn("**SpecTrace Version**:", md_match)
            self.assertIn("**Requirement Text**:", md_match)
            self.assertNotIn("supersecrettoken123", md_match)
            self.assertIn("<REDACTED>", md_match)

            # Mismatched hashes -> unavailable
            rec_stale = _make_run_record(spec, hashes=("0" * 64, "1" * 64))
            save_artifact(
                proj,
                ArtifactCategory.RUNS,
                "run_stale",
                serialize_run_record(rec_stale),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=True,
            )
            _, md_stale = rep_svc.export_run_markdown(proj, "run_stale")
            self.assertIn("unavailable", md_stale.lower())
            self.assertNotIn("returns 200", md_stale.split("## Diagnostics")[0].split("**Requirement Text**")[1].split("\n")[0])

    def test_fix7_keyboard_interrupt_exits_nonzero_without_traceback(self) -> None:
        spec = _make_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            proj = Path(tmpdir) / "proj"
            _init_proj_with_spec(proj, spec)
            with patch(
                "featureguard.cli.main.handle_project_info",
                side_effect=KeyboardInterrupt,
            ):
                rc, out, err = _run_cli(["--project-path", str(proj), "project", "info"])
            self.assertEqual(rc, 130)
            self.assertEqual(err.strip(), "Interrupted.")
            self.assertNotIn("Traceback", out + err)

    def test_fix8_local_model_wait_message_on_stderr_only(self) -> None:
        from featureguard.llm.base import LLMResponse

        spec = _make_spec()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            _init_proj_with_spec(proj, spec)
            req_file = tmp / "reqs.txt"
            req_file.write_text("REQ-001: GET /api/health returns 200.", encoding="utf-8")

            class _FakeOllama:
                def __init__(self, payload: str) -> None:
                    self._payload = payload

                def generate(self, request: object) -> LLMResponse:
                    return LLMResponse(self._payload, "ollama", "fake-local", 1.0)

            extract_json = json.dumps(
                {
                    "requirements": [
                        {
                            "title": "Health",
                            "excerpt": "GET /api/health returns 200.",
                            "actor": None,
                            "preconditions": [],
                            "action": {"text": "GET /api/health", "provenance": "explicit", "excerpt": "GET /api/health"},
                            "expected_outcomes": [{"text": "returns 200", "provenance": "explicit", "excerpt": "returns 200"}],
                            "constraints": [],
                            "invariants": [],
                            "status": "clear",
                            "ambiguities": [],
                        }
                    ],
                    "global_invariants": [],
                }
            )
            with patch(
                "featureguard.services.project_service.ProjectService.build_local_provider",
                return_value=_FakeOllama(extract_json),
            ):
                rc, stdout, stderr = _run_cli(
                    [
                        "--json", "--project-path", str(proj),
                        "requirements", "analyze", "--file", str(req_file), "--spec-name", "s_wait",
                    ]
                )
            self.assertEqual(rc, int(ExitCode.OK), stderr)
            self.assertIn("Waiting for local model", stderr)
            self.assertIn("timeout", stderr.lower())
            # --json stdout remains valid JSON with no extra stderr text mixed in
            parsed = json.loads(stdout)
            self.assertEqual(parsed["spec_name"], "s_wait")

            # Same check for model generate --ai
            with patch(
                "featureguard.services.project_service.ProjectService.build_local_provider",
                return_value=_FakeOllama(json.dumps({"entities": [], "variables": [], "transitions": []})),
            ):
                rc2, stdout2, stderr2 = _run_cli(
                    [
                        "--json", "--project-path", str(proj),
                        "model", "generate", "s_wait", "--ai", "--candidate-name", "c_wait",
                    ]
                )
            self.assertEqual(rc2, int(ExitCode.OK), stderr2)
            self.assertIn("Waiting for local model", stderr2)
            self.assertIn("timeout", stderr2.lower())
            parsed2 = json.loads(stdout2)
            self.assertEqual(parsed2["candidate_name"], "c_wait")


if __name__ == "__main__":
    unittest.main()
