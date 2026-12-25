"""Unit and cross-process CLI tests for M20.8B ApprovedContractImportBundle."""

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
from featureguard.contracts import (
    ApprovedContractImportBundle,
    build_import_bundle,
    deserialize_import_bundle,
    export_review_template,
    normalize_openapi_document,
    parse_openapi_document,
    serialize_import_bundle,
    synthesize_contract_drafts,
    validate_review_decisions,
)
from featureguard.project import create_project
from featureguard.services import ContractService, ServiceApprovalError, ServiceNotFoundError, ServiceValidationError

_SPEC_V1 = {
    "openapi": "3.0.3",
    "info": {"title": "Members API", "version": "1.0.0"},
    "paths": {
        "/members": {
            "post": {
                "operationId": "createMember",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["email"],
                                "properties": {
                                    "email": {"type": "string", "format": "email"},
                                    "api_key": {"type": "string"},
                                },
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
    "info": {"title": "Members API", "version": "2.0.0"},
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


class TestContractImportBundle(unittest.TestCase):
    def test_model_determinism_tampering_and_secret_rejection(self) -> None:
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "Notes API", "version": "1.0.0"},
            "paths": {
                "/notes": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["body"],
                                        "properties": {"body": {"type": "string"}},
                                    }
                                }
                            }
                        },
                        "responses": {"201": {"description": "Created"}},
                    }
                }
            },
        }
        contract = normalize_openapi_document(parse_openapi_document(json.dumps(doc)))
        drafts = synthesize_contract_drafts(contract).to_dict()
        tmpl = export_review_template("notes_drafts", drafts)
        approved_id = tmpl["decisions"][0]["draft_id"]
        decisions = [
            {"draft_id": d["draft_id"], "decision": "approve" if d["draft_id"] == approved_id else "reject"}
            for d in tmpl["decisions"]
        ]
        ts = datetime(2026, 12, 25, 8, 0, 0, tzinfo=timezone.utc)
        review = validate_review_decisions(
            "notes_drafts",
            drafts,
            contract_id=contract.contract_id,
            contract_sha256=contract.content_sha256(),
            reviewer_id="alice",
            decisions=decisions,
            reviewed_at=ts,
        )

        bundle = build_import_bundle(
            contract_id=contract.contract_id,
            contract_sha256=contract.content_sha256(),
            draft_set_name="notes_drafts",
            draft_set_payload=drafts,
            review=review,
            importer_id="bob",
            imported_at=ts,
        )
        self.assertIsInstance(bundle, ApprovedContractImportBundle)
        self.assertTrue(bundle.advisory_only)
        self.assertFalse(bundle.auto_imported)
        self.assertFalse(bundle.executable)
        self.assertEqual(bundle.approved_draft_ids, (approved_id,))

        ser = serialize_import_bundle(bundle)
        reloaded = deserialize_import_bundle(ser)
        self.assertEqual(serialize_import_bundle(reloaded), ser)

        # Tampering fails closed
        tampered = dict(ser, importer_id="eve")
        with self.assertRaises(ValueError):
            deserialize_import_bundle(tampered)

        # Plaintext secret field rejected
        with self.assertRaises(ValueError):
            ApprovedContractImportBundle(
                import_id=bundle.import_id,
                imported_at=ts,
                importer_id="bob",
                reviewer_id="alice",
                contract_id=bundle.contract_id,
                contract_sha256=bundle.contract_sha256,
                draft_set_name=bundle.draft_set_name,
                draft_set_sha256=bundle.draft_set_sha256,
                review_id=bundle.review_id,
                review_sha256=bundle.review_sha256,
                source_operation_ids=bundle.source_operation_ids,
                approved_draft_ids=bundle.approved_draft_ids,
                approved_payload_drafts=({"draft_id": "x", "payload": {"password": "real-plaintext-secret"}},),
                approved_assertion_drafts=(),
            )

        # Structured SecretReference placeholder is allowed
        safe_bundle = ApprovedContractImportBundle(
            import_id=bundle.import_id,
            imported_at=ts,
            importer_id="bob",
            reviewer_id="alice",
            contract_id=bundle.contract_id,
            contract_sha256=bundle.contract_sha256,
            draft_set_name=bundle.draft_set_name,
            draft_set_sha256=bundle.draft_set_sha256,
            review_id=bundle.review_id,
            review_sha256=bundle.review_sha256,
            source_operation_ids=bundle.source_operation_ids,
            approved_draft_ids=bundle.approved_draft_ids,
            approved_payload_drafts=({"draft_id": "x", "payload": {"api_key": "${API_KEY}"}},),
            approved_assertion_drafts=(),
        )
        self.assertEqual(len(safe_bundle.approved_payload_drafts), 1)

    def test_service_and_cross_process_cli_import_approved(self) -> None:
        svc = ContractService()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = base / "workspace"
            create_project(proj, "ImportDemo")
            oapi = base / "openapi.json"
            oapi.write_text(json.dumps(_SPEC_V1), encoding="utf-8")

            # Seed via service (without plaintext secrets in drafts)
            doc_no_secret = {
                "openapi": "3.0.3",
                "info": {"title": "Members API", "version": "1.0.0"},
                "paths": {
                    "/members": {
                        "post": {
                            "operationId": "createMember",
                            "requestBody": {
                                "required": True,
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "required": ["email"],
                                            "properties": {"email": {"type": "string", "format": "email"}},
                                        }
                                    }
                                },
                            },
                            "responses": {"201": {"description": "Created"}},
                        }
                    }
                },
            }
            oapi.write_text(json.dumps(doc_no_secret), encoding="utf-8")
            contract = svc.inspect_file(oapi)
            svc.save_contract(proj, contract, name="members_v1")
            res, _ = svc.generate_and_save_drafts(proj, "members_v1", draft_set_name="members_drafts")
            self.assertTrue(len(res.payload_drafts) > 0)
            self.assertTrue(len(res.assertion_drafts) > 0)
            tmpl = svc.export_review_template(proj, "members_drafts")
            approved_ids = {res.payload_drafts[0].draft_id, res.assertion_drafts[0].draft_id}
            decisions = [
                {"draft_id": d["draft_id"], "decision": "approve" if d["draft_id"] in approved_ids else "reject"}
                for d in tmpl["decisions"]
            ]
            svc.record_review(
                proj,
                "members_v1",
                "members_drafts",
                review_name="members_rev",
                reviewer_id="alice",
                decisions=decisions,
            )

            # Missing --confirm fails
            r_noconf = _run_subprocess_cli(
                [
                    "--project-path", str(proj), "contract", "import-approved",
                    "members_drafts", "--review", "members_rev", "--reviewer", "bob",
                ],
                cwd=base,
            )
            self.assertEqual(r_noconf.returncode, int(ExitCode.INVALID_USAGE))

            # Blank --reviewer fails
            r_blank = _run_subprocess_cli(
                [
                    "--project-path", str(proj), "contract", "import-approved",
                    "members_drafts", "--review", "members_rev", "--reviewer", "   ", "--confirm",
                ],
                cwd=base,
            )
            self.assertEqual(r_blank.returncode, int(ExitCode.INVALID_USAGE))

            # Cross-process import succeeds
            r_ok = _run_subprocess_cli(
                [
                    "--json", "--project-path", str(proj), "contract", "import-approved",
                    "members_drafts", "--review", "members_rev", "--reviewer", "bob",
                    "--save-as", "members_import", "--confirm",
                ],
                cwd=base,
            )
            self.assertEqual(r_ok.returncode, int(ExitCode.OK), msg=r_ok.stderr)
            imp_json = json.loads(r_ok.stdout)
            self.assertEqual(imp_json["saved_as"], "members_import")
            self.assertEqual(set(imp_json["approved_draft_ids"]), approved_ids)
            self.assertTrue(imp_json["advisory_only"])
            self.assertFalse(imp_json["auto_imported"])
            self.assertFalse(imp_json["executable"])

            # Reload from fresh service call
            reloaded = svc.load_import_bundle(proj, "members_import")
            self.assertEqual(reloaded.content_sha256(), imp_json["content_sha256"])

            # Non-overwrite enforced
            r_dup = _run_subprocess_cli(
                [
                    "--project-path", str(proj), "contract", "import-approved",
                    "members_drafts", "--review", "members_rev", "--reviewer", "bob",
                    "--save-as", "members_import", "--confirm",
                ],
                cwd=base,
            )
            self.assertNotEqual(r_dup.returncode, int(ExitCode.OK))

            # Path traversal rejected
            r_trav = _run_subprocess_cli(
                [
                    "--project-path", str(proj), "contract", "import-approved",
                    "members_drafts", "--review", "members_rev", "--reviewer", "bob",
                    "--save-as", "../evil", "--confirm",
                ],
                cwd=base,
            )
            self.assertNotEqual(r_trav.returncode, int(ExitCode.OK))

            # Missing review raises ServiceNotFoundError
            with self.assertRaises(ServiceNotFoundError):
                svc.import_approved_drafts(
                    proj,
                    "members_v1",
                    "members_drafts",
                    review_name="missing_rev",
                    importer_id="bob",
                    import_name="should_not_exist",
                )

            # Tampered review rejected and leaves no partial bundle
            rev_path = proj / "approvals" / "members_rev.json"
            orig_bytes = rev_path.read_bytes()
            rev_obj = json.loads(orig_bytes.decode("utf-8"))
            if "payload" in rev_obj and isinstance(rev_obj["payload"], dict):
                rev_obj["payload"]["reviewer_id"] = "mallory"
            else:
                rev_obj["reviewer_id"] = "mallory"
            rev_path.write_text(json.dumps(rev_obj), encoding="utf-8")
            with self.assertRaises(ServiceValidationError):
                svc.import_approved_drafts(
                    proj,
                    "members_v1",
                    "members_drafts",
                    review_name="members_rev",
                    importer_id="bob",
                    import_name="tampered_bundle",
                )
            self.assertFalse((proj / "artifacts" / "tampered_bundle.json").exists())
            rev_path.write_bytes(orig_bytes)

            # Stale contract invalidates import
            oapi_v2 = base / "openapi_v2.json"
            oapi_v2.write_text(json.dumps(_SPEC_V2), encoding="utf-8")
            svc.save_contract(proj, svc.inspect_file(oapi_v2), name="members_v1", overwrite=True)
            with self.assertRaises(ServiceApprovalError):
                svc.import_approved_drafts(
                    proj,
                    "members_v1",
                    "members_drafts",
                    review_name="members_rev",
                    importer_id="bob",
                    import_name="stale_bundle",
                )
            self.assertFalse((proj / "artifacts" / "stale_bundle.json").exists())

            # Architectural boundaries: requirements/, bindings/, models/, runs/ untouched
            for dname in ("requirements", "bindings", "models", "runs"):
                self.assertEqual(list((proj / dname).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
