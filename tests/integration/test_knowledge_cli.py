"""Integration tests for FeatureGuard M16.5 KnowledgeService and CLI."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from featureguard.cli.main import main as cli_main
from featureguard.knowledge import (
    RETRIEVED_KNOWLEDGE_LABEL,
    KnowledgeValidationStatus,
    MemoryScope,
    ProjectMemoryStore,
    capture_experience,
    extract_knowledge_items,
)
from featureguard.project import create_project
from featureguard.services import KnowledgeService
from featureguard.services.errors import ServiceValidationError
from types import SimpleNamespace


def _seed_project(proj_root: Path, project_id: str) -> str:
    store = ProjectMemoryStore(proj_root)
    exp = capture_experience(
        project_id=project_id,
        recorded_at="2026-12-19T10:00:00+00:00",
        localization_report=SimpleNamespace(
            assessments=(
                SimpleNamespace(
                    gaps=(SimpleNamespace(kind=SimpleNamespace(value="missing_state_mutation")),)
                ),
            )
        ),
        deep_analysis=SimpleNamespace(
            pipeline_sha256="c" * 64,
            truncated=False,
            is_complete=True,
            codebase_index=SimpleNamespace(
                routes=(SimpleNamespace(framework=SimpleNamespace(value="fastapi")),),
                symbols=(SimpleNamespace(qualified_name="create_app.<locals>.delete_item"),),
            ),
        ),
    )
    store.save_experience(exp)
    items = extract_knowledge_items(exp)
    target = next(i for i in items if "DELETE" in i.title)
    store.save_item(target)
    return target.knowledge_id


def _run_cli(args: list[str], *, shared_dir: Path) -> tuple[int, str, str]:
    old = os.environ.get("FEATUREGUARD_KNOWLEDGE_DIR")
    os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = str(shared_dir)
    out = io.StringIO()
    err = io.StringIO()
    try:
        code = cli_main(args, stdout=out, stderr=err)
    finally:
        if old is None:
            os.environ.pop("FEATUREGUARD_KNOWLEDGE_DIR", None)
        else:
            os.environ["FEATUREGUARD_KNOWLEDGE_DIR"] = old
    return code, out.getvalue(), err.getvalue()


class TestKnowledgeServiceAndCLI(unittest.TestCase):
    def test_full_cli_lifecycle_and_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj_a = Path(tmp) / "proj_a"
            proj_b = Path(tmp) / "proj_b"
            shared = Path(tmp) / "shared"
            handle_a = create_project(proj_a, "ProjectAlpha")
            create_project(proj_b, "ProjectBeta")
            kid = _seed_project(proj_a, handle_a.metadata.project_id)

            # List & isolation
            code, out, err = _run_cli(
                ["--json", "--project-path", str(proj_a), "knowledge", "list", "--scope", "project"],
                shared_dir=shared,
            )
            self.assertEqual(code, 0, err)
            data = json.loads(out)
            self.assertEqual(data["advisory_notice"], RETRIEVED_KNOWLEDGE_LABEL)
            self.assertEqual(len(data["items"]), 1)
            sha = data["items"][0]["content_sha256"]

            # Project B cannot see Project A's memory
            code_b, out_b, _ = _run_cli(
                ["--json", "--project-path", str(proj_b), "knowledge", "list", "--scope", "project"],
                shared_dir=shared,
            )
            self.assertEqual(code_b, 0)
            self.assertEqual(json.loads(out_b)["items"], [])

            # Candidates lists local item before promotion
            code_c, out_c, _ = _run_cli(
                ["--json", "--project-path", str(proj_a), "knowledge", "candidates"],
                shared_dir=shared,
            )
            self.assertEqual(code_c, 0)
            self.assertEqual([i["knowledge_id"] for i in json.loads(out_c)["candidates"]], [kid])

            # Promote without --confirm fails with exit code 2
            code_nc, _, err_nc = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj_a),
                    "knowledge",
                    "promote",
                    kid,
                    "--sha256",
                    sha,
                    "--approved-by",
                    "alice",
                    "--reason",
                    "Reusable pattern",
                ],
                shared_dir=shared,
            )
            self.assertEqual(code_nc, 2, err_nc)

            # Stale SHA-256 fails closed
            code_st, _, _ = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj_a),
                    "knowledge",
                    "promote",
                    kid,
                    "--sha256",
                    "0" * 64,
                    "--approved-by",
                    "alice",
                    "--reason",
                    "Stale hash",
                    "--confirm",
                ],
                shared_dir=shared,
            )
            self.assertNotEqual(code_st, 0)

            # Valid explicit promotion succeeds and strips project_id
            code_p, out_p, err_p = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj_a),
                    "knowledge",
                    "promote",
                    kid,
                    "--sha256",
                    sha,
                    "--approved-by",
                    "alice",
                    "--reason",
                    "Reusable DELETE check",
                    "--confirm",
                ],
                shared_dir=shared,
            )
            self.assertEqual(code_p, 0, err_p)
            shared_item = json.loads(out_p)["shared_item"]
            shared_id = shared_item["knowledge_id"]
            self.assertEqual(shared_item["scope"], MemoryScope.SHARED_GLOBAL.value)
            self.assertIsNone(shared_item["provenance"]["project_id"])

            # Duplicate promotion rejected
            code_dup, _, _ = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj_a),
                    "knowledge",
                    "promote",
                    kid,
                    "--sha256",
                    sha,
                    "--approved-by",
                    "alice",
                    "--reason",
                    "Duplicate",
                    "--confirm",
                ],
                shared_dir=shared,
            )
            self.assertNotEqual(code_dup, 0)

            # Search from Project B retrieves shared (never Project A's local item)
            code_s, out_s, _ = _run_cli(
                [
                    "--json",
                    "--project-path",
                    str(proj_b),
                    "knowledge",
                    "search",
                    "DELETE",
                    "--scope",
                    "both",
                    "--framework",
                    "fastapi",
                ],
                shared_dir=shared,
            )
            self.assertEqual(code_s, 0)
            sdata = json.loads(out_s)
            self.assertEqual(sdata["project_local"], [])
            self.assertEqual([h["item"]["knowledge_id"] for h in sdata["shared"]], [shared_id])

            # Deprecate requires --confirm, then hides from shared search & appends revision
            code_dnc, _, _ = _run_cli(
                [
                    "--json",
                    "knowledge",
                    "deprecate",
                    shared_id,
                    "--scope",
                    "shared",
                    "--actor",
                    "alice",
                    "--reason",
                    "Old note",
                ],
                shared_dir=shared,
            )
            self.assertEqual(code_dnc, 2)

            code_d, out_d, err_d = _run_cli(
                [
                    "--json",
                    "knowledge",
                    "deprecate",
                    shared_id,
                    "--scope",
                    "shared",
                    "--actor",
                    "alice",
                    "--reason",
                    "Old note",
                    "--confirm",
                ],
                shared_dir=shared,
            )
            self.assertEqual(code_d, 0, err_d)
            self.assertEqual(
                json.loads(out_d)["item"]["validation_status"],
                KnowledgeValidationStatus.DEPRECATED.value,
            )

            # Revoke appends revision 3
            code_r, out_r, err_r = _run_cli(
                [
                    "--json",
                    "knowledge",
                    "revoke",
                    shared_id,
                    "--scope",
                    "shared",
                    "--actor",
                    "alice",
                    "--reason",
                    "No longer valid",
                    "--confirm",
                ],
                shared_dir=shared,
            )
            self.assertEqual(code_r, 0, err_r)
            self.assertEqual(json.loads(out_r)["item"]["revision"], 3)

            # History preserves promote -> deprecate -> revoke
            code_h, out_h, _ = _run_cli(
                ["--json", "knowledge", "history", shared_id, "--scope", "shared"],
                shared_dir=shared,
            )
            self.assertEqual(code_h, 0)
            self.assertEqual(
                [r["action"] for r in json.loads(out_h)["revisions"]],
                ["promote", "deprecate", "revoke"],
            )

            # Normal shared search excludes revoked record
            code_s2, out_s2, _ = _run_cli(
                ["--json", "knowledge", "search", "DELETE", "--scope", "shared"],
                shared_dir=shared,
            )
            self.assertEqual(code_s2, 0)
            self.assertEqual(json.loads(out_s2)["shared"], [])

            # Service rejects invalid scope cleanly
            svc = KnowledgeService(shared_dir=shared)
            with self.assertRaises(ServiceValidationError):
                svc.search(scope="invalid", query=SimpleNamespace())  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
