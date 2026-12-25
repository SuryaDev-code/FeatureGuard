"""Unit & persistence integration tests for M21.2 VerificationDiffService."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.coverage import (
    ASSERTION_META_SCHEMA_VERSION,
    AssertionMetadataSidecar,
    AssertionStrength,
    CoverageChangeKind,
    ExpectedValueSummary,
    PersistedAssertionMeta,
    StrengthTransitionKind,
    VerdictTransitionKind,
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
from featureguard.services import (
    ServiceNotFoundError,
    ServiceValidationError,
    VerificationDiffService,
)
from featureguard.services.models import DOMAIN_SERIALIZATION_VERSION, RunRecord, WorkflowStatus
from featureguard.services.serialization import serialize_run_record

_HASH_1 = "1" * 64
_HASH_2 = "2" * 64
_HASH_3 = "3" * 64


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


def _save_run_with_sidecar(
    root: Path,
    *,
    run_name: str,
    workflow_id: str,
    spec_id: str = "spec-1",
    spec_hashes: tuple[str, str] = (_HASH_1, _HASH_2),
    reqs: tuple[RequirementVerificationResult, ...] | None = (),
    sidecar_entries: tuple[PersistedAssertionMeta, ...] | None = None,
    corrupt_sidecar_sha: bool = False,
) -> Path:
    meta_ref: str | None = None
    meta_sha: str | None = None
    if sidecar_entries is not None:
        sc = AssertionMetadataSidecar(
            schema_version=ASSERTION_META_SCHEMA_VERSION,
            run_id=workflow_id,
            workflow_id=workflow_id,
            spec_id=spec_id,
            spec_hashes=spec_hashes,
            assertions=sidecar_entries,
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
        if corrupt_sidecar_sha:
            meta_sha = "f" * 64

    report = None
    if reqs is not None:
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
        project_id="proj-diff",
        status=WorkflowStatus.COMPLETED,
        spec_id=spec_id,
        spec_hashes=spec_hashes,
        verification_report=report,
        recorded_at=datetime(2026, 12, 25, 9, 0, 0, tzinfo=timezone.utc),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        assertion_meta_ref=meta_ref,
        assertion_meta_sha256=meta_sha,
    )
    return save_artifact(
        root,
        ArtifactCategory.RUNS,
        run_name,
        serialize_run_record(rec),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        overwrite=True,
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


class TestVerificationDiffService(unittest.TestCase):
    def test_valid_runs_with_sidecars_and_read_only_guarantee(self) -> None:
        svc = VerificationDiffService()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            create_project(root, "DiffDemo")

            _save_run_with_sidecar(
                root,
                run_name="run_base",
                workflow_id="wf-base",
                reqs=(
                    _make_req("REQ-001", OracleVerdictKind.PASS),
                    _make_req("REQ-002", OracleVerdictKind.FAIL),
                    _make_req("REQ-003", OracleVerdictKind.PASS),
                    _make_req("REQ-004", OracleVerdictKind.PASS),
                ),
                sidecar_entries=(
                    _asrt("a1", "REQ-001", AssertionKind.JSON_FIELD_EQUALS, AssertionStrength.STRONG),
                    _asrt("a2", "REQ-002", AssertionKind.HTTP_STATUS, AssertionStrength.WEAK),
                ),
            )
            _save_run_with_sidecar(
                root,
                run_name="run_cand",
                workflow_id="wf-cand",
                reqs=(
                    _make_req("REQ-001", OracleVerdictKind.FAIL),
                    _make_req("REQ-002", OracleVerdictKind.PASS),
                    _make_req("REQ-003", OracleVerdictKind.PASS),
                    _make_req("REQ-005", OracleVerdictKind.PASS),
                ),
                sidecar_entries=(
                    _asrt("a1", "REQ-001", AssertionKind.HTTP_STATUS, AssertionStrength.WEAK),
                    _asrt("a2", "REQ-002", AssertionKind.JSON_FIELD_EQUALS, AssertionStrength.STRONG),
                ),
            )

            before = _snapshot_tree(root)
            rep1 = svc.diff_runs(root, "run_base", "run_cand")
            rep2 = svc.diff_runs(root, "run_base", "run_cand")
            self.assertEqual(rep1.to_dict(), rep2.to_dict())
            self.assertEqual(_snapshot_tree(root), before)

            v_map = {d.requirement_id: d.transition for d in rep1.verdict_diffs}
            self.assertEqual(v_map["REQ-001"], VerdictTransitionKind.PASS_TO_FAIL)
            self.assertEqual(v_map["REQ-002"], VerdictTransitionKind.FAIL_TO_PASS)
            self.assertEqual(v_map["REQ-003"], VerdictTransitionKind.UNCHANGED)
            self.assertEqual(v_map["REQ-004"], VerdictTransitionKind.REMOVED)
            self.assertEqual(v_map["REQ-005"], VerdictTransitionKind.NEW)

            self.assertTrue(rep1.sidecars_available)
            s_map = {d.assertion_id: d.transition for d in rep1.strength_diffs}
            self.assertEqual(s_map["a1"], StrengthTransitionKind.WEAKER)
            self.assertEqual(s_map["a2"], StrengthTransitionKind.STRONGER)

            # No spec_name supplied -> coverage UNAVAILABLE (never zero)
            self.assertFalse(rep1.coverage_available)
            self.assertTrue(all(d.change is CoverageChangeKind.UNAVAILABLE for d in rep1.coverage_diffs))

    def test_missing_and_rejected_sidecars_and_fail_closed_errors(self) -> None:
        svc = VerificationDiffService()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            create_project(root, "DiffEdgeCases")

            _save_run_with_sidecar(
                root,
                run_name="run_no_meta",
                workflow_id="wf-no-meta",
                reqs=(_make_req("REQ-001", OracleVerdictKind.PASS),),
                sidecar_entries=None,
            )
            _save_run_with_sidecar(
                root,
                run_name="run_bad_meta",
                workflow_id="wf-bad-meta",
                reqs=(_make_req("REQ-001", OracleVerdictKind.PASS),),
                sidecar_entries=(
                    _asrt("a1", "REQ-001", AssertionKind.HTTP_STATUS, AssertionStrength.WEAK),
                ),
                corrupt_sidecar_sha=True,
            )
            _save_run_with_sidecar(
                root,
                run_name="run_no_report",
                workflow_id="wf-no-report",
                reqs=None,
                sidecar_entries=None,
            )
            _save_run_with_sidecar(
                root,
                run_name="run_other_spec",
                workflow_id="wf-other-spec",
                spec_id="spec-other",
                spec_hashes=(_HASH_2, _HASH_3),
                reqs=(_make_req("REQ-001", OracleVerdictKind.PASS),),
                sidecar_entries=None,
            )
            _save_run_with_sidecar(
                root,
                run_name="run_dups",
                workflow_id="wf-dups",
                reqs=(
                    _make_req("REQ-001", OracleVerdictKind.PASS),
                    _make_req("REQ-001", OracleVerdictKind.FAIL),
                ),
                sidecar_entries=None,
            )

            # Missing & digest-mismatched sidecars -> sidecars_available=False, strength UNAVAILABLE
            rep_bad = svc.diff_runs(root, "run_no_meta", "run_bad_meta")
            self.assertFalse(rep_bad.sidecars_available)
            self.assertTrue(all(d.transition is StrengthTransitionKind.UNAVAILABLE for d in rep_bad.strength_diffs))
            self.assertTrue(any("rejected" in w.lower() for w in rep_bad.warnings))

            # Missing VerificationReport -> inventories_comparable=False, never fabricates REMOVED
            rep_inc = svc.diff_runs(root, "run_no_meta", "run_no_report")
            self.assertFalse(rep_inc.inventories_comparable)
            self.assertEqual(rep_inc.verdict_diffs[0].transition, VerdictTransitionKind.UNAVAILABLE)

            # Duplicate requirement IDs -> inventories_comparable=False, duplicate marked UNAVAILABLE
            rep_dup = svc.diff_runs(root, "run_no_meta", "run_dups")
            self.assertFalse(rep_dup.inventories_comparable)
            self.assertIn("REQ-001", rep_dup.duplicate_ids)
            self.assertEqual(rep_dup.verdict_diffs[0].transition, VerdictTransitionKind.UNAVAILABLE)

            # Incompatible specs fail closed
            with self.assertRaises(ServiceValidationError):
                svc.diff_runs(root, "run_no_meta", "run_other_spec")

            # Missing run raises ServiceNotFoundError
            with self.assertRaises(ServiceNotFoundError):
                svc.diff_runs(root, "run_no_meta", "missing_run")

            # Corrupt run record raises ServiceValidationError
            corrupt_path = root / "runs" / "corrupt_run.json"
            corrupt_path.write_text(json.dumps({"bad": "envelope"}), encoding="utf-8")
            with self.assertRaises(ServiceValidationError):
                svc.diff_runs(root, "run_no_meta", "corrupt_run")


if __name__ == "__main__":
    unittest.main()
