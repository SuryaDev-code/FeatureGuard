"""Unit and cross-process CLI tests for M20.8C deterministic contract staleness detection."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from featureguard.cli import ExitCode
from featureguard.contracts import ContractImportStalenessStatus
from featureguard.project import create_project
from featureguard.services import ContractService, ServiceNotFoundError

_SPEC_V1 = {
    "openapi": "3.0.3",
    "info": {"title": "Tasks API", "version": "1.0.0"},
    "paths": {
        "/tasks": {
            "post": {
                "operationId": "createTask",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["title"],
                                "properties": {"title": {"type": "string", "minLength": 1}},
                            }
                        }
                    },
                },
                "responses": {"201": {"description": "Created"}},
            }
        }
    },
}

_SPEC_V2 = {
    **_SPEC_V1,
    "info": {"title": "Tasks API", "version": "2.0.0"},
}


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


def _seed_bundle(svc: ContractService, base: Path, proj: Path, spec: dict, prefix: str) -> str:
    oapi = base / f"{prefix}.json"
    oapi.write_text(json.dumps(spec), encoding="utf-8")
    c = svc.inspect_file(oapi)
    svc.save_contract(proj, c, name=prefix, overwrite=True)
    res, _ = svc.generate_and_save_drafts(proj, prefix, draft_set_name=f"{prefix}_drafts", overwrite=True)
    tmpl = svc.export_review_template(proj, f"{prefix}_drafts")
    approved_id = res.payload_drafts[0].draft_id
    decisions = [
        {"draft_id": d["draft_id"], "decision": "approve" if d["draft_id"] == approved_id else "reject"}
        for d in tmpl["decisions"]
    ]
    svc.record_review(
        proj,
        prefix,
        f"{prefix}_drafts",
        review_name=f"{prefix}_rev",
        reviewer_id="alice",
        decisions=decisions,
        overwrite=True,
    )
    import_name = f"{prefix}_import"
    svc.import_approved_drafts(
        proj,
        prefix,
        f"{prefix}_drafts",
        review_name=f"{prefix}_rev",
        importer_id="bob",
        import_name=import_name,
        overwrite=True,
    )
    return import_name


class TestContractStaleness(unittest.TestCase):
    def test_current_stale_missing_malformed_tampered_and_readonly(self) -> None:
        svc = ContractService()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = base / "workspace"
            create_project(proj, "StalenessDemo")

            imp_v1 = _seed_bundle(svc, base, proj, _SPEC_V1, "tasks_api")

            # 1. CURRENT (and deterministic repeated checks + zero filesystem mutation + zero network)
            before = _snapshot_tree(proj)
            with mock.patch.object(socket, "create_connection", side_effect=AssertionError("Network forbidden")):
                r_curr_1 = svc.check_import_staleness(proj, imp_v1)
                r_curr_2 = svc.check_import_staleness(proj, imp_v1)
            self.assertEqual(r_curr_1.status, ContractImportStalenessStatus.CURRENT)
            self.assertEqual(r_curr_1.to_dict(), r_curr_2.to_dict())
            self.assertEqual(_snapshot_tree(proj), before)

            # Cross-process CLI check reports CURRENT
            cli_curr = _run_subprocess_cli(
                ["--json", "--project-path", str(proj), "contract", "imports", "check", imp_v1],
                cwd=base,
            )
            self.assertEqual(cli_curr.returncode, int(ExitCode.OK), msg=cli_curr.stderr)
            self.assertEqual(json.loads(cli_curr.stdout)["status"], "current")

            # 2a. Explicit --contract reports STALE when version/contract_id changes (bundle untouched)
            bundle_path = proj / "artifacts" / f"{imp_v1}.json"
            orig_bundle_bytes = bundle_path.read_bytes()
            v2_file = base / "tasks_v2.json"
            v2_file.write_text(json.dumps(_SPEC_V2), encoding="utf-8")
            svc.save_contract(proj, svc.inspect_file(v2_file), name="tasks_api", overwrite=True)

            r_stale = svc.check_import_staleness(proj, imp_v1, contract_name="tasks_api")
            self.assertEqual(r_stale.status, ContractImportStalenessStatus.STALE)
            self.assertNotEqual(r_stale.recorded_contract_sha256, r_stale.current_contract_sha256)
            self.assertEqual(bundle_path.read_bytes(), orig_bundle_bytes)

            cli_stale = _run_subprocess_cli(
                [
                    "--json", "--project-path", str(proj), "contract", "imports", "check",
                    imp_v1, "--contract", "tasks_api",
                ],
                cwd=base,
            )
            self.assertEqual(cli_stale.returncode, int(ExitCode.OK), msg=cli_stale.stderr)
            self.assertEqual(json.loads(cli_stale.stdout)["status"], "stale")

            # 2b. Without --contract, changed contract_id reports CONTRACT_NOT_FOUND (never CURRENT)
            self.assertEqual(
                svc.check_import_staleness(proj, imp_v1).status,
                ContractImportStalenessStatus.CONTRACT_NOT_FOUND,
            )

            # 3. Multiple imports referencing different contract versions
            imp_v2 = _seed_bundle(svc, base, proj, _SPEC_V2, "tasks_api_v2")
            self.assertEqual(
                svc.check_import_staleness(proj, imp_v1, contract_name="tasks_api_v2").status,
                ContractImportStalenessStatus.STALE,
            )
            self.assertEqual(
                svc.check_import_staleness(proj, imp_v2, contract_name="tasks_api_v2").status,
                ContractImportStalenessStatus.CURRENT,
            )

            # Auto-discovery with multiple contracts sharing contract_id -> UNVERIFIABLE
            r_ambig = svc.check_import_staleness(proj, imp_v2)
            self.assertEqual(r_ambig.status, ContractImportStalenessStatus.UNVERIFIABLE)

            # 4. Missing referenced contract -> CONTRACT_NOT_FOUND
            r_miss_c = svc.check_import_staleness(proj, imp_v1, contract_name="does_not_exist")
            self.assertEqual(r_miss_c.status, ContractImportStalenessStatus.CONTRACT_NOT_FOUND)
            (proj / "artifacts" / "tasks_api.json").unlink()
            (proj / "artifacts" / "tasks_api_v2.json").unlink()
            self.assertEqual(
                svc.check_import_staleness(proj, imp_v1).status,
                ContractImportStalenessStatus.CONTRACT_NOT_FOUND,
            )

            # 5. Missing imported bundle raises ServiceNotFoundError / non-zero CLI
            with self.assertRaises(ServiceNotFoundError):
                svc.check_import_staleness(proj, "missing_import")
            cli_miss = _run_subprocess_cli(
                ["--project-path", str(proj), "contract", "imports", "check", "missing_import"],
                cwd=base,
            )
            self.assertNotEqual(cli_miss.returncode, int(ExitCode.OK))

            # 6. Malformed bundle -> INVALID_BUNDLE
            bad_path = proj / "artifacts" / "bad_bundle.json"
            bad_path.write_text("{not valid json", encoding="utf-8")
            r_mal = svc.check_import_staleness(proj, "bad_bundle")
            self.assertEqual(r_mal.status, ContractImportStalenessStatus.INVALID_BUNDLE)

            # 7. Tampered bundle fingerprint -> INVALID_BUNDLE
            tampered_obj = json.loads(orig_bundle_bytes.decode("utf-8"))
            if "payload" in tampered_obj and isinstance(tampered_obj["payload"], dict):
                tampered_obj["payload"]["importer_id"] = "mallory"
            else:
                tampered_obj["importer_id"] = "mallory"
            tamp_path = proj / "artifacts" / "tamp_bundle.json"
            tamp_path.write_text(json.dumps(tampered_obj), encoding="utf-8")
            r_tamp = svc.check_import_staleness(proj, "tamp_bundle")
            self.assertEqual(r_tamp.status, ContractImportStalenessStatus.INVALID_BUNDLE)

            # Verify requirements, bindings, models, runs untouched
            for dname in ("requirements", "bindings", "models", "runs"):
                self.assertEqual(list((proj / dname).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
