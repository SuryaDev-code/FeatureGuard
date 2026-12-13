"""Unit tests for M8.5 `featureguard report export` CLI command."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.explainer.models import (
    ExplanationMetadata,
    ExplanationResult,
    RequirementExplanation,
    VerificationExplanation,
)
from featureguard.oracle.models import (
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.orchestrator import WorkflowStatus
from featureguard.project import ArtifactCategory, save_artifact
from featureguard.requirements import RequirementStatus
from featureguard.services import RunRecord, serialize_run_record


def _seed_run_with_explanation(proj: Path, run_id: str) -> None:
    report = VerificationReport(
        report_id=f"RPT-{run_id}",
        spec_id="SPEC-001",
        original_text_sha256="a" * 64,
        normalized_text_sha256="b" * 64,
        run_id=run_id,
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
            workflow_id=run_id,
            overall_verdict=OracleVerdictKind.PASS,
            summary="Order creation passed.\x00",
            requirement_explanations=(
                RequirementExplanation(
                    requirement_id="REQ-001",
                    reported_status=ImplementationStatus.IMPLEMENTED,
                    explanation="Observed 201 status.",
                    supporting_evidence_refs=("REQ-001:step-1",),
                ),
            ),
            recommended_investigations=("Check `audit` logs.",),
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
    record = RunRecord(
        workflow_id=run_id,
        project_id="proj-rep",
        status=WorkflowStatus.COMPLETED,
        spec_id="SPEC-001",
        candidate_id="CAND-1",
        candidate_version=1,
        model_approval_verified=True,
        verification_report=report,
        explanation_requested=True,
        explanation_result=explanation,
    )
    save_artifact(
        proj,
        ArtifactCategory.RUNS,
        run_id,
        serialize_run_record(record),
        overwrite=True,
    )


class TestCLIReports(unittest.TestCase):
    def test_report_export_json_markdown_overwrite_and_traversal_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            main(["init", "RepProj", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO())
            _seed_run_with_explanation(proj, "run-rep")

            # 1. JSON export
            out_json = io.StringIO()
            code_json = main(
                ["--json", "--project-path", str(proj), "report", "export", "run-rep", "--format", "json"],
                stdout=out_json,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_json, int(ExitCode.OK))
            json_path = Path(json.loads(out_json.getvalue())["output_path"])
            self.assertTrue(json_path.exists())

            # 2. Markdown export
            out_md = io.StringIO()
            code_md = main(
                ["--project-path", str(proj), "report", "export", "run-rep", "--format", "markdown"],
                stdout=out_md,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_md, int(ExitCode.OK))
            md_path = proj / "reports" / "run-rep_report.md"
            self.assertTrue(md_path.exists())
            md_content = md_path.read_text(encoding="utf-8")
            self.assertIn("AUTHORITATIVE VERIFICATION RESULTS", md_content)
            self.assertIn("AI-GENERATED EXPLANATION (Non-Authoritative)", md_content)
            self.assertNotIn("\x00", md_content)

            # 3. Overwrite protection
            err_ow = io.StringIO()
            code_ow = main(
                ["--project-path", str(proj), "report", "export", "run-rep", "--format", "markdown"],
                stdout=io.StringIO(),
                stderr=err_ow,
            )
            self.assertEqual(code_ow, int(ExitCode.INVALID_USAGE))

            # Explicit --overwrite succeeds
            self.assertEqual(
                main(
                    [
                        "--project-path",
                        str(proj),
                        "report",
                        "export",
                        "run-rep",
                        "--format",
                        "markdown",
                        "--overwrite",
                    ],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )

            # 4. Path traversal rejected
            err_trav = io.StringIO()
            code_trav = main(
                [
                    "--project-path",
                    str(proj),
                    "report",
                    "export",
                    "run-rep",
                    "--format",
                    "markdown",
                    "--out",
                    "../escape.md",
                ],
                stdout=io.StringIO(),
                stderr=err_trav,
            )
            self.assertEqual(code_trav, int(ExitCode.PROJECT_INVALID))


if __name__ == "__main__":
    unittest.main()
