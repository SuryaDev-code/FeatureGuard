"""Unit tests for M9.4B `featureguard code` advisory Code Intelligence CLI."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.project import ArtifactCategory, save_artifact
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.services import DOMAIN_SERIALIZATION_VERSION, serialize_spec


def _span(full: str, sub: str, line: int) -> SourceSpan:
    start = full.index(sub)
    return SourceSpan(start, start + len(sub), line, line, sub)


def _sample_spec() -> ExpectedBehaviourSpec:
    line1 = "A customer can create an order in draft status."
    line2 = "A customer can export an invoice PDF."
    text = f"{line1}\n{line2}"
    return ExpectedBehaviourSpec(
        spec_id="SPEC-CODE-1",
        original_text_sha256="a" * 64,
        normalized_text_sha256="b" * 64,
        requirements=(
            AtomicRequirement(
                requirement_id="REQ-001",
                title="Create order",
                source_span=_span(text, line1, 1),
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("create an order", ProvenanceKind.EXPLICIT, _span(text, "create an order", 1)),
                expected_outcomes=(
                    ProvenancedClaim("order in draft status", ProvenanceKind.EXPLICIT, _span(text, "in draft status", 1)),
                ),
                constraints=(),
                invariants=(),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-002",
                title="Export invoice",
                source_span=_span(text, line2, 2),
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("export an invoice PDF", ProvenanceKind.EXPLICIT, _span(text, "export an invoice PDF", 2)),
                expected_outcomes=(
                    ProvenancedClaim("invoice PDF downloaded", ProvenanceKind.EXPLICIT, _span(text, "export an invoice PDF", 2)),
                ),
                constraints=(),
                invariants=(),
                status=RequirementStatus.CLEAR,
            ),
        ),
    )


def _write_candidate(src_dir: Path) -> None:
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "app.py").write_text(
        "from fastapi import FastAPI\n\n"
        "app = FastAPI()\n\n"
        "@app.post('/orders', status_code=201)\n"
        "def create_order():\n"
        "    return {'status': 'draft'}\n",
        encoding="utf-8",
    )


def _run(argv: list[str], *, cwd: Path | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, stdout=out, stderr=err, cwd=cwd)
    return code, out.getvalue(), err.getvalue()


class CLICodeIntelTests(unittest.TestCase):
    def test_code_inspect_trace_evidence_and_export_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "candidate"
            _write_candidate(src)
            proj = root / "proj"
            self.assertEqual(_run(["init", "Demo", "--path", str(proj)])[0], int(ExitCode.OK))
            save_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                "spec",
                serialize_spec(_sample_spec()),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            # 1. Standalone unsaved inspect (--limit, --framework)
            c_unsaved, out_unsaved, err_unsaved = _run(
                ["--json", "code", "inspect", "--source", str(src), "--framework", "fastapi", "--limit", "5"]
            )
            self.assertEqual(c_unsaved, int(ExitCode.OK), err_unsaved)
            unsaved_payload = json.loads(out_unsaved)
            self.assertTrue(unsaved_payload["advisory"])
            self.assertFalse(unsaved_payload["authoritative_for_verdicts"])
            self.assertFalse(unsaved_payload["saved"])
            self.assertEqual(unsaved_payload["counts"]["routes"], 1)

            # 2. Saved inspect with spec traceability
            c_saved, out_saved, err_saved = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "code",
                    "inspect",
                    "--source",
                    str(src),
                    "--spec",
                    "spec",
                    "--save-as",
                    "scan_01",
                ]
            )
            self.assertEqual(c_saved, int(ExitCode.OK), err_saved)
            saved_payload = json.loads(out_saved)
            self.assertTrue(saved_payload["saved"])
            route_id = saved_payload["routes"][0]["route_id"]

            # 3. code trace (full and --unmapped-only)
            c_tr, out_tr, err_tr = _run(
                ["--json", "--project-path", str(proj), "code", "trace", "--analysis", "scan_01"]
            )
            self.assertEqual(c_tr, int(ExitCode.OK), err_tr)
            tr_payload = json.loads(out_tr)
            self.assertTrue(tr_payload["advisory"])
            self.assertFalse(tr_payload["authoritative_for_verdicts"])
            self.assertTrue(any(link["requirement_id"] == "REQ-001" for link in tr_payload["links"]))
            self.assertIn("REQ-002", tr_payload["unmapped_requirement_ids"])

            c_unm, out_unm, err_unm = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "code",
                    "trace",
                    "--analysis",
                    "scan_01",
                    "--unmapped-only",
                ]
            )
            self.assertEqual(c_unm, int(ExitCode.OK), err_unm)
            unm_payload = json.loads(out_unm)
            self.assertTrue(unm_payload["unmapped_only"])
            self.assertEqual(unm_payload["links"], [])
            self.assertEqual(unm_payload["unmapped_requirement_ids"], ["REQ-002"])

            # 4. code evidence (valid and unknown ID)
            c_ev, out_ev, err_ev = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "code",
                    "evidence",
                    route_id,
                    "--analysis",
                    "scan_01",
                ]
            )
            self.assertEqual(c_ev, int(ExitCode.OK), err_ev)
            ev_payload = json.loads(out_ev)
            self.assertTrue(ev_payload["advisory"])
            self.assertEqual(ev_payload["target_id"], route_id)
            self.assertIn("excerpt", ev_payload["location"])

            c_ev_bad, _, _ = _run(
                [
                    "--project-path",
                    str(proj),
                    "code",
                    "evidence",
                    "UNKNOWN-999",
                    "--analysis",
                    "scan_01",
                ]
            )
            self.assertEqual(c_ev_bad, int(ExitCode.PROJECT_INVALID))

            # 5. code export (JSON & Markdown, does not rescan even if src is deleted, overwrite protection)
            (src / "app.py").unlink()
            src.rmdir()
            out_json = root / "exports" / "code.json"
            out_md = root / "exports" / "code.md"

            c_ej, out_ej, err_ej = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "code",
                    "export",
                    "--format",
                    "json",
                    "--analysis",
                    "scan_01",
                    "--out",
                    str(out_json),
                ]
            )
            self.assertEqual(c_ej, int(ExitCode.OK), err_ej)
            exported_json = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(exported_json["advisory"])
            self.assertFalse(exported_json["authoritative_for_verdicts"])

            c_em, out_em, err_em = _run(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "code",
                    "export",
                    "--format",
                    "markdown",
                    "--analysis",
                    "scan_01",
                    "--out",
                    str(out_md),
                ]
            )
            self.assertEqual(c_em, int(ExitCode.OK), err_em)
            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("ADVISORY ONLY (M5)", md_text)
            self.assertIn("REQ-002", md_text)

            # Overwrite protection & path traversal rejection
            c_dup, _, _ = _run(
                [
                    "--project-path",
                    str(proj),
                    "code",
                    "export",
                    "--format",
                    "json",
                    "--analysis",
                    "scan_01",
                    "--out",
                    str(out_json),
                ]
            )
            self.assertEqual(c_dup, int(ExitCode.INVALID_USAGE))

            c_trav, _, _ = _run(
                [
                    "--project-path",
                    str(proj),
                    "code",
                    "export",
                    "--format",
                    "json",
                    "--analysis",
                    "scan_01",
                    "--out",
                    "../escape.json",
                ]
            )
            self.assertEqual(c_trav, int(ExitCode.PROJECT_INVALID))

    def test_code_error_cases_missing_source_malformed_and_corrupt_analysis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            self.assertEqual(_run(["init", "Demo", "--path", str(proj)])[0], int(ExitCode.OK))

            # Missing source directory
            c_miss, _, _ = _run(["code", "inspect", "--source", str(root / "nope")])
            self.assertEqual(c_miss, int(ExitCode.PROJECT_INVALID))

            # Missing saved analysis
            c_no_ana, _, _ = _run(
                ["--project-path", str(proj), "code", "trace", "--analysis", "missing_scan"]
            )
            self.assertEqual(c_no_ana, int(ExitCode.PROJECT_INVALID))

            # Malformed persisted analysis
            save_artifact(
                proj,
                ArtifactCategory.ARTIFACTS,
                "corrupt_scan",
                {"advisory": True, "bad": "data"},
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            c_bad, _, _ = _run(
                ["--project-path", str(proj), "code", "trace", "--analysis", "corrupt_scan"]
            )
            self.assertEqual(c_bad, int(ExitCode.PROJECT_INVALID))


if __name__ == "__main__":
    unittest.main()
