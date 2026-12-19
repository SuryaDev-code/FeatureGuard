"""Integration tests for M11.6 ``featureguard diagnose`` CLI."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

from featureguard.cli.main import main as cli_main
from featureguard.oracle.models import (
    AssertionResult,
    EvidenceCitation,
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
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
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    serialize_run_record,
    serialize_spec,
)
from featureguard.services.models import RunRecord

REPO_ROOT = Path(__file__).resolve().parents[2]


def _seed_workspace(proj: Path) -> None:
    create_project(proj, "DiagCLIDemo")
    action = "delete existing student by id receiving 204"
    digest = hashlib.sha256(b"SPEC-SM").hexdigest()
    sp = SourceSpan(0, len(action), 1, 1, action)
    spec = ExpectedBehaviourSpec(
        spec_id="SPEC-SM",
        original_text_sha256=digest,
        normalized_text_sha256=digest,
        requirements=(
            AtomicRequirement(
                requirement_id="REQ-004",
                title="Delete student",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim(action, ProvenanceKind.EXPLICIT, sp),
                expected_outcomes=(ProvenancedClaim("Returns HTTP 204", ProvenanceKind.EXPLICIT, sp),),
                constraints=(),
                invariants=(),
                source_span=sp,
                status=RequirementStatus.CLEAR,
            ),
        ),
    )
    save_artifact(
        proj,
        ArtifactCategory.REQUIREMENTS,
        "spec",
        serialize_spec(spec),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
    )
    for name, wf_id, verdict in (
        ("run_fail", "wf-1", OracleVerdictKind.FAIL),
        ("run_pass", "wf-2", OracleVerdictKind.PASS),
    ):
        vr = VerificationReport(
            report_id=f"VR-{wf_id}",
            spec_id="SPEC-SM",
            original_text_sha256=digest,
            normalized_text_sha256=digest,
            run_id=f"RUN-{wf_id}",
            requirement_results=(
                RequirementVerificationResult(
                    requirement_id="REQ-004",
                    title="Delete student",
                    spec_status=RequirementStatus.CLEAR,
                    verdict=verdict,
                    implementation_status=(
                        ImplementationStatus.MISSING
                        if verdict == OracleVerdictKind.FAIL
                        else ImplementationStatus.IMPLEMENTED
                    ),
                    authoritative_claim_count=1,
                    non_authoritative_claim_count=0,
                    target_assertion_results=(
                        AssertionResult(
                            assertion_id="A-DEL",
                            claim_ref="REQ-004.action",
                            verdict=verdict,
                            reason="obs",
                            evidence=EvidenceCitation(
                                sequence_id="SEQ-1",
                                status_code=200 if verdict == OracleVerdictKind.FAIL else 204,
                                detail="obs",
                            ),
                        ),
                    ),
                ),
            ),
            global_invariant_results=(),
            overall_verdict=verdict,
            counts_by_verdict={verdict.value: 1},
        )
        rec = RunRecord(
            workflow_id=wf_id,
            project_id="proj-cli",
            status=WorkflowStatus.COMPLETED,
            spec_id="SPEC-SM",
            spec_hashes=(digest, digest),
            verification_report=vr,
        )
        save_artifact(
            proj,
            ArtifactCategory.RUNS,
            name,
            serialize_run_record(rec),
            schema_version=DOMAIN_SERIALIZATION_VERSION,
        )


def _run_json(argv: list[str]) -> tuple[int, dict]:
    buf = io.StringIO()
    rc = cli_main(["--json", *argv], stdout=buf)
    return rc, json.loads(buf.getvalue())


class TestDiagnoseCLI:
    def test_end_to_end_cli_workflow(self, tmp_path: Path) -> None:
        proj = tmp_path / "proj"
        _seed_workspace(proj)

        rc, cap = _run_json(["diagnose", "capture", "run_fail", "--project-path", str(proj)])
        assert rc == 0, f"capture failed: {cap}"
        fc_id = cap["failure_case_id"]

        rc, lst = _run_json(["diagnose", "list", "--project-path", str(proj)])
        assert rc == 0
        assert lst["failure_case_ids"] == [fc_id]

        rc, shown = _run_json(["diagnose", "show", fc_id, "--project-path", str(proj)])
        assert rc == 0
        assert shown["failure_case_id"] == fc_id

        imperfect_root = (
            REPO_ROOT / "examples" / "student_management" / "intentionally_imperfect" / "app"
        )
        rc, loc = _run_json(
            [
                "diagnose",
                "localize",
                fc_id,
                "--source",
                str(imperfect_root),
                "--spec",
                "spec",
                "--project-path",
                str(proj),
            ]
        )
        assert rc == 0
        assert loc["failure_case_id"] == fc_id

        md_out = tmp_path / "diag_wf.md"
        rc, wf = _run_json(
            [
                "diagnose",
                "workflow",
                fc_id,
                "--source",
                str(imperfect_root),
                "--spec",
                "spec",
                "--format",
                "markdown",
                "--out",
                str(md_out),
                "--project-path",
                str(proj),
            ]
        )
        assert rc == 0
        assert wf["failure_case_id"] == fc_id
        assert md_out.is_file()

        rc, prep = _run_json(
            [
                "diagnose",
                "prepare-reproduction",
                fc_id,
                "--target-url",
                "http://127.0.0.1:8002",
                "--methods",
                "DELETE",
                "--project-path",
                str(proj),
            ]
        )
        assert rc == 0
        assert prep["requires_explicit_approval"] is True
        assert prep["executed"] is False

        rc, cmp_rep = _run_json(
            ["diagnose", "compare", fc_id, "run_fail", "run_pass", "--project-path", str(proj)]
        )
        assert rc == 0
        assert cmp_rep["overall_status"] == "improved"
        assert cmp_rep["resolved_requirement_ids"] == ["REQ-004"]

        # Invalid ID returns non-zero exit code
        rc_bad, _ = _run_json(["diagnose", "show", "../escape", "--project-path", str(proj)])
        assert rc_bad != 0
