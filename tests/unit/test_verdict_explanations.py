"""Unit tests for M9.3C.4 verification verdict explanations across CLI and reports."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.oracle.models import (
    AssertionResult,
    EvidenceCitation,
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.orchestrator import OrchestrationDiagnostic, WorkflowStatus
from featureguard.project import ArtifactCategory, save_artifact
from featureguard.requirements.models import RequirementStatus
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    ReportService,
    RunRecord,
    VerificationService,
    explain_requirement_result,
    explain_verification_report,
    serialize_run_record,
)
from featureguard.stateflow.validator import ValidationIssueSeverity


def _make_sample_report() -> VerificationReport:
    req_impl = RequirementVerificationResult(
        requirement_id="REQ-001",
        title="Create order",
        spec_status=RequirementStatus.CLEAR,
        verdict=OracleVerdictKind.PASS,
        implementation_status=ImplementationStatus.IMPLEMENTED,
        authoritative_claim_count=1,
        non_authoritative_claim_count=0,
        target_assertion_results=(
            AssertionResult(
                assertion_id="A-001",
                claim_ref="expected_outcomes[0]",
                verdict=OracleVerdictKind.PASS,
                reason="HTTP 201 and status=='DRAFT' matched.",
                evidence=EvidenceCitation(sequence_id="SEQ-1", step_id="STEP-1", status_code=201),
            ),
        ),
    )
    req_partial = RequirementVerificationResult(
        requirement_id="REQ-002",
        title="Cancel order",
        spec_status=RequirementStatus.CLEAR,
        verdict=OracleVerdictKind.FAIL,
        implementation_status=ImplementationStatus.PARTIALLY_IMPLEMENTED,
        authoritative_claim_count=2,
        non_authoritative_claim_count=0,
        target_assertion_results=(
            AssertionResult(
                assertion_id="A-002",
                claim_ref="expected_outcomes[0]",
                verdict=OracleVerdictKind.PASS,
                reason="HTTP 200 returned.",
                evidence=EvidenceCitation(sequence_id="SEQ-2", step_id="STEP-1", status_code=200),
            ),
            AssertionResult(
                assertion_id="A-003",
                claim_ref="expected_outcomes[1]",
                verdict=OracleVerdictKind.FAIL,
                reason="Expected status=='CANCELLED', got 'DRAFT'.",
                evidence=EvidenceCitation(sequence_id="SEQ-2", step_id="STEP-2", status_code=200),
            ),
        ),
    )
    req_missing = RequirementVerificationResult(
        requirement_id="REQ-003",
        title="Delete order",
        spec_status=RequirementStatus.CLEAR,
        verdict=OracleVerdictKind.FAIL,
        implementation_status=ImplementationStatus.MISSING,
        authoritative_claim_count=1,
        non_authoritative_claim_count=0,
        target_assertion_results=(
            AssertionResult(
                assertion_id="A-004",
                claim_ref="expected_outcomes[0]",
                verdict=OracleVerdictKind.FAIL,
                reason="Expected HTTP 204, got 404.",
                evidence=EvidenceCitation(sequence_id="SEQ-3", step_id="STEP-1", status_code=404),
            ),
        ),
    )
    req_unverified = RequirementVerificationResult(
        requirement_id="REQ-004",
        title="Refund order",
        spec_status=RequirementStatus.CLEAR,
        verdict=OracleVerdictKind.INSUFFICIENT_EVIDENCE,
        implementation_status=ImplementationStatus.UNVERIFIED,
        authoritative_claim_count=1,
        non_authoritative_claim_count=0,
        unmapped_authoritative_claims=("expected_outcomes[0]",),
        summary="No executable binding mapped for refund transition.",
    )
    return VerificationReport(
        report_id="REP-001",
        spec_id="SPEC-001",
        original_text_sha256="a" * 64,
        normalized_text_sha256="b" * 64,
        run_id="RUN-001",
        requirement_results=(req_impl, req_partial, req_missing, req_unverified),
        global_invariant_results=(),
        overall_verdict=OracleVerdictKind.FAIL,
        counts_by_verdict={
            "pass": 1,
            "fail": 2,
            "insufficient_evidence": 1,
            "blocked_by_spec": 0,
            "not_evaluable": 0,
        },
        trace_sequence_ids=("SEQ-1", "SEQ-2", "SEQ-3"),
    )


class VerdictExplanationTests(unittest.TestCase):
    def test_all_four_verdicts_explained_accurately(self) -> None:
        report = _make_sample_report()
        by_id = {
            r.requirement_id: explain_requirement_result(r)
            for r in report.requirement_results
        }

        # IMPLEMENTED: evidence summary, no universal correctness claim
        impl = by_id["REQ-001"]
        self.assertEqual(impl["implementation_status"], "implemented")
        self.assertEqual(impl["assertion_counts"]["passed"], 1)
        self.assertIn("does not claim universal correctness", impl["explanation"])
        self.assertEqual(len(impl["passed_assertions"]), 1)

        # PARTIALLY_IMPLEMENTED: passed and unmet separated
        part = by_id["REQ-002"]
        self.assertEqual(part["implementation_status"], "partially_implemented")
        self.assertEqual(part["assertion_counts"]["passed"], 1)
        self.assertEqual(part["assertion_counts"]["failed"], 1)
        self.assertEqual(len(part["passed_assertions"]), 1)
        self.assertEqual(len(part["unmet_assertions"]), 1)

        # MISSING: runtime evidence, not static code absence
        miss = by_id["REQ-003"]
        self.assertEqual(miss["implementation_status"], "missing")
        self.assertEqual(len(miss["unmet_assertions"]), 1)
        self.assertIn("observed HTTP responses", miss["explanation"])
        self.assertIn("not static code absence", miss["explanation"])

        # UNVERIFIED: explicitly distinguished from MISSING, no fabricated reason
        unv = by_id["REQ-004"]
        self.assertEqual(unv["implementation_status"], "unverified")
        self.assertIn("UNVERIFIED does NOT mean MISSING", unv["explanation"])
        self.assertEqual(len(unv["limitations"]), 1)

    def test_historical_run_without_report_handled_honestly(self) -> None:
        rec = RunRecord(
            workflow_id="WF-HIST-001",
            project_id="PROJ-1",
            status=WorkflowStatus.AWAITING_MODEL_APPROVAL,
            spec_id="SPEC-001",
            candidate_id="CAND-1",
            candidate_version=1,
            model_approval_verified=False,
            verification_report=None,
            diagnostics=(
                OrchestrationDiagnostic(
                    code="UNAPPROVED_ACTION_BINDING",
                    severity=ValidationIssueSeverity.ERROR,
                    module="stateflow",
                    message="Binding pending approval.",
                ),
            ),
        )
        summary = explain_verification_report(rec)
        self.assertIsNone(summary["overall_verdict"])
        self.assertEqual(summary["requirement_explanations"], [])
        self.assertTrue(any("verification was not rerun" in lim for lim in summary["limitations"]))

    def test_runs_show_verify_and_report_export_surface_verdict_explanations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            main(["init", "Demo", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO())

            rec = RunRecord(
                workflow_id="WF-EXP-001",
                project_id="PROJ-1",
                status=WorkflowStatus.COMPLETED,
                spec_id="SPEC-001",
                candidate_id="CAND-1",
                candidate_version=1,
                model_approval_verified=True,
                verification_report=_make_sample_report(),
            )
            ver_svc = VerificationService()
            save_artifact(
                proj,
                ArtifactCategory.RUNS,
                "run_exp",
                serialize_run_record(rec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=True,
            )

            # 1. runs show (terminal + json)
            out_txt = io.StringIO()
            code_txt = main(
                ["--project-path", str(proj), "runs", "show", "run_exp"],
                stdout=out_txt,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_txt, int(ExitCode.OK))
            txt = out_txt.getvalue()
            self.assertIn("UNVERIFIED does NOT mean MISSING", txt)
            self.assertIn("Verdict Definitions (M4 Authority)", txt)

            out_json = io.StringIO()
            code_json = main(
                ["--json", "--project-path", str(proj), "runs", "show", "run_exp"],
                stdout=out_json,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_json, int(ExitCode.OK))
            payload = json.loads(out_json.getvalue())
            self.assertIn("verdict_summary", payload)
            self.assertEqual(len(payload["verdict_summary"]["requirement_explanations"]), 4)

            # 2. report export markdown & json
            rep_svc = ReportService(ver_svc)
            md_path, md_content = rep_svc.export_run_markdown(proj, "run_exp", overwrite=True)
            self.assertTrue(md_path.exists())
            self.assertIn("Verdict Definitions & Evidence Rules", md_content)
            self.assertIn("UNVERIFIED does NOT mean MISSING", md_content)
            self.assertIn("Unmet Assertion", md_content)

            json_path = rep_svc.export_run_json(proj, "run_exp", overwrite=True)
            envelope = json.loads(json_path.read_text(encoding="utf-8"))
            exported_json = envelope["payload"]
            self.assertIn("run_record", exported_json)
            self.assertIn("verdict_summary", exported_json)
            self.assertEqual(
                exported_json["verdict_summary"]["counts_by_status"]["unverified"],
                1,
            )


if __name__ == "__main__":
    unittest.main()
