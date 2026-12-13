"""Unit tests for M8.5 `featureguard runs` CLI commands."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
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


def _seed_run(proj: Path, run_id: str, verdict: OracleVerdictKind) -> None:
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
                verdict=verdict,
                implementation_status=(
                    ImplementationStatus.IMPLEMENTED
                    if verdict == OracleVerdictKind.PASS
                    else ImplementationStatus.PARTIALLY_IMPLEMENTED
                ),
                authoritative_claim_count=1,
                non_authoritative_claim_count=0,
            ),
        ),
        global_invariant_results=(),
        overall_verdict=verdict,
        counts_by_verdict={verdict.value: 1},
    )
    record = RunRecord(
        workflow_id=run_id,
        project_id="proj-1",
        status=WorkflowStatus.COMPLETED,
        spec_id="SPEC-001",
        candidate_id="CAND-1",
        candidate_version=1,
        model_approval_verified=True,
        verification_report=report,
    )
    save_artifact(
        proj,
        ArtifactCategory.RUNS,
        run_id,
        serialize_run_record(record),
        overwrite=True,
    )


class TestCLIRuns(unittest.TestCase):
    def test_runs_list_show_filtering_and_corrupted_run_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            main(["init", "RunsProj", "--path", str(proj)], stdout=io.StringIO(), stderr=io.StringIO())

            _seed_run(proj, "run-1", OracleVerdictKind.PASS)
            _seed_run(proj, "run-2", OracleVerdictKind.FAIL)

            # 1. List runs
            out_list = io.StringIO()
            code_list = main(
                ["--json", "--project-path", str(proj), "runs", "list"],
                stdout=out_list,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_list, int(ExitCode.OK))
            runs = json.loads(out_list.getvalue())["runs"]
            self.assertEqual({r["run_id"] for r in runs}, {"run-1", "run-2"})

            # 2. Show run
            out_show = io.StringIO()
            code_show = main(
                ["--project-path", str(proj), "runs", "show", "run-1"],
                stdout=out_show,
                stderr=io.StringIO(),
            )
            self.assertEqual(code_show, int(ExitCode.OK))
            self.assertIn("AUTHORITATIVE VERIFICATION RESULTS (M4)", out_show.getvalue())
            self.assertIn("Overall Verdict: pass", out_show.getvalue())

            # 3. Missing run returns PROJECT_INVALID
            err_missing = io.StringIO()
            self.assertEqual(
                main(
                    ["--project-path", str(proj), "runs", "show", "missing-run"],
                    stdout=io.StringIO(),
                    stderr=err_missing,
                ),
                int(ExitCode.PROJECT_INVALID),
            )

            # 4. Unsupported schema version rejected on runs show
            run_file = proj / "runs" / "run-2.json"
            raw = json.loads(run_file.read_text(encoding="utf-8"))
            raw["schema_version"] = "99.0"
            run_file.write_text(json.dumps(raw), encoding="utf-8")

            err_schema = io.StringIO()
            self.assertEqual(
                main(
                    ["--project-path", str(proj), "runs", "show", "run-2"],
                    stdout=io.StringIO(),
                    stderr=err_schema,
                ),
                int(ExitCode.PROJECT_INVALID),
            )


if __name__ == "__main__":
    unittest.main()
