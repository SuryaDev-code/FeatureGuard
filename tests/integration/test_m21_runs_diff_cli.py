"""Cross-process CLI integration tests for M21.3 `featureguard runs diff`."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from featureguard.cli import ExitCode
from featureguard.coverage import (
    ASSERTION_META_SCHEMA_VERSION,
    AssertionMetadataSidecar,
    AssertionStrength,
    ExpectedValueSummary,
    PersistedAssertionMeta,
    serialize_assertion_meta,
)
from featureguard.oracle.models import (
    AssertionKind,
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import RequirementStatus
from featureguard.services.models import DOMAIN_SERIALIZATION_VERSION, RunRecord, WorkflowStatus
from featureguard.services.serialization import serialize_run_record

_HASH_1 = "1" * 64
_HASH_2 = "2" * 64
_HASH_3 = "3" * 64


def _run_subprocess_cli(argv: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    src_path = str(Path(__file__).resolve().parents[2] / "src")
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing}" if existing else src_path
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from featureguard.cli import main; raise SystemExit(main(sys.argv[1:]))",
            *argv,
        ],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _make_req(req_id: str, verdict: OracleVerdictKind) -> RequirementVerificationResult:
    status_map = {
        OracleVerdictKind.PASS: ImplementationStatus.IMPLEMENTED,
        OracleVerdictKind.FAIL: ImplementationStatus.MISSING,
    }
    return RequirementVerificationResult(
        requirement_id=req_id,
        title=f"Requirement {req_id}",
        spec_status=RequirementStatus.CLEAR,
        verdict=verdict,
        implementation_status=status_map.get(verdict, ImplementationStatus.UNVERIFIED),
        authoritative_claim_count=1,
        non_authoritative_claim_count=0,
    )


def _asrt(aid: str, req_id: str, kind: AssertionKind, strength: AssertionStrength) -> PersistedAssertionMeta:
    return PersistedAssertionMeta(
        assertion_id=aid,
        requirement_id=req_id,
        invariant_id=None,
        claim_ref=f"claim-{req_id}",
        sequence_id="seq-1",
        step_id="step-1",
        kind=kind,
        json_path="$.id" if kind is not AssertionKind.HTTP_STATUS else None,
        var_name=None,
        header_name=None,
        baseline_step_id=None,
        expected_summary=ExpectedValueSummary(
            value_type="int" if kind is AssertionKind.HTTP_STATUS else "str",
            op=None,
            is_null=False,
            is_short_literal=True,
            expected_sha256=_HASH_3,
        ),
        verdict=OracleVerdictKind.PASS,
        redacted_placeholder_observed=False,
        strength=strength,
    )


def _save_run(
    root: Path,
    run_name: str,
    workflow_id: str,
    reqs: tuple[RequirementVerificationResult, ...],
    *,
    spec_id: str = "spec-students",
    spec_hashes: tuple[str, str] = (_HASH_1, _HASH_2),
    assertions: tuple[PersistedAssertionMeta, ...] | None = None,
) -> None:
    meta_ref = None
    meta_sha = None
    if assertions is not None:
        sc = AssertionMetadataSidecar(
            schema_version=ASSERTION_META_SCHEMA_VERSION,
            run_id=workflow_id,
            workflow_id=workflow_id,
            spec_id=spec_id,
            spec_hashes=spec_hashes,
            assertions=assertions,
            sequence_summaries=(),
        )
        meta_sha = sc.content_sha256()
        meta_stem = f"{run_name}.{meta_sha[:16]}.assertion_meta"
        meta_ref = f"{meta_stem}.json"
        save_artifact(
            root,
            ArtifactCategory.RUNS,
            meta_stem,
            serialize_assertion_meta(sc),
            schema_version=ASSERTION_META_SCHEMA_VERSION,
            overwrite=True,
        )

    report = VerificationReport(
        report_id=f"rep-{workflow_id}",
        spec_id=spec_id,
        original_text_sha256=spec_hashes[0],
        normalized_text_sha256=spec_hashes[1],
        run_id=workflow_id,
        requirement_results=reqs,
        global_invariant_results=(),
        overall_verdict=OracleVerdictKind.PASS,
        counts_by_verdict={},
    )
    rec = RunRecord(
        workflow_id=workflow_id,
        project_id="proj-cli-diff",
        status=WorkflowStatus.COMPLETED,
        spec_id=spec_id,
        spec_hashes=spec_hashes,
        verification_report=report,
        recorded_at=datetime(2026, 12, 25, 10, 0, 0, tzinfo=timezone.utc),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        assertion_meta_ref=meta_ref,
        assertion_meta_sha256=meta_sha,
    )
    save_artifact(
        root,
        ArtifactCategory.RUNS,
        run_name,
        serialize_run_record(rec),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        overwrite=True,
    )


class TestRunsDiffCLI(unittest.TestCase):
    def test_cross_process_diff_text_json_errors_and_readonly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = base / "workspace"
            create_project(proj, "RunsDiffCLIDemo")

            _save_run(
                proj,
                "run_base",
                "wf-base",
                (
                    _make_req("REQ-001", OracleVerdictKind.PASS),
                    _make_req("REQ-002", OracleVerdictKind.FAIL),
                ),
                assertions=(
                    _asrt("a1", "REQ-001", AssertionKind.JSON_FIELD_EQUALS, AssertionStrength.STRONG),
                    _asrt("a2", "REQ-002", AssertionKind.HTTP_STATUS, AssertionStrength.WEAK),
                ),
            )
            _save_run(
                proj,
                "run_cand",
                "wf-cand",
                (
                    _make_req("REQ-001", OracleVerdictKind.FAIL),
                    _make_req("REQ-002", OracleVerdictKind.PASS),
                ),
                assertions=(
                    _asrt("a1", "REQ-001", AssertionKind.HTTP_STATUS, AssertionStrength.WEAK),
                    _asrt("a2", "REQ-002", AssertionKind.JSON_FIELD_EQUALS, AssertionStrength.STRONG),
                ),
            )
            _save_run(
                proj,
                "run_other",
                "wf-other",
                (_make_req("REQ-001", OracleVerdictKind.PASS),),
                spec_id="spec-other",
                spec_hashes=(_HASH_2, _HASH_3),
            )

            before = _snapshot_tree(proj)

            # Help works
            r_help = _run_subprocess_cli(["runs", "diff", "--help"], cwd=base)
            self.assertEqual(r_help.returncode, int(ExitCode.OK), msg=r_help.stderr)

            # Cross-process text output
            r_txt = _run_subprocess_cli(
                ["--project-path", str(proj), "runs", "diff", "run_base", "run_cand"],
                cwd=base,
            )
            self.assertEqual(r_txt.returncode, int(ExitCode.OK), msg=r_txt.stderr)
            self.assertIn("pass_to_fail", r_txt.stdout)
            self.assertIn("fail_to_pass", r_txt.stdout)
            self.assertIn("REQ-001", r_txt.stdout)
            self.assertIn("REQ-002", r_txt.stdout)
            self.assertIn("weaker", r_txt.stdout)
            self.assertIn("stronger", r_txt.stdout)
            self.assertNotIn(str(proj), r_txt.stdout)

            # Cross-process JSON output is deterministic
            r_j1 = _run_subprocess_cli(
                ["--json", "--project-path", str(proj), "runs", "diff", "run_base", "run_cand"],
                cwd=base,
            )
            r_j2 = _run_subprocess_cli(
                ["--json", "--project-path", str(proj), "runs", "diff", "run_base", "run_cand"],
                cwd=base,
            )
            self.assertEqual(r_j1.returncode, int(ExitCode.OK), msg=r_j1.stderr)
            self.assertEqual(r_j1.stdout, r_j2.stdout)
            payload = json.loads(r_j1.stdout)
            self.assertEqual(payload["summary"]["verdict_regressions"], 1)
            self.assertEqual(payload["summary"]["verdict_improvements"], 1)
            self.assertFalse(payload["coverage_available"])
            self.assertTrue(payload["sidecars_available"])

            # Fatal error cases return non-zero
            for bad_args in (
                ["--project-path", str(proj), "runs", "diff", "missing_base", "run_cand"],
                ["--project-path", str(proj), "runs", "diff", "run_base", "missing_cand"],
                ["--project-path", str(proj), "runs", "diff", "run_base", "run_other"],
                ["--project-path", str(proj), "runs", "diff", "../escape", "run_cand"],
            ):
                rb = _run_subprocess_cli(bad_args, cwd=base)
                self.assertNotEqual(rb.returncode, int(ExitCode.OK), msg=f"Expected failure for {bad_args}")

            # Read-only filesystem guarantee across all CLI calls
            self.assertEqual(_snapshot_tree(proj), before)

            # Corrupt run returns non-zero
            (proj / "runs" / "corrupt_run.json").write_text("{broken", encoding="utf-8")
            rc = _run_subprocess_cli(
                ["--project-path", str(proj), "runs", "diff", "run_base", "corrupt_run"],
                cwd=base,
            )
            self.assertNotEqual(rc.returncode, int(ExitCode.OK))


if __name__ == "__main__":
    unittest.main()
