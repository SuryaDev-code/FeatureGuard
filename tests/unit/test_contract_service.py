"""Unit tests for M20.7A ContractService persistence and fail-closed review."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from featureguard.project import create_project
from featureguard.services import ContractService, ServiceApprovalError, ServiceNotFoundError, ServiceValidationError

_SPEC_V1 = {
    "openapi": "3.0.3",
    "info": {"title": "Orders API", "version": "1.0.0"},
    "paths": {
        "/orders": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["sku"],
                                "properties": {"sku": {"type": "string", "minLength": 2}},
                            }
                        }
                    }
                },
                "responses": {"201": {"description": "Created"}},
            }
        }
    },
}

_SPEC_V2 = {
    **_SPEC_V1,
    "info": {"title": "Orders API", "version": "2.0.0"},
}


class TestContractService(unittest.TestCase):
    def test_inspect_persist_drafts_review_and_non_overwrite(self) -> None:
        svc = ContractService()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            create_project(root, "ContractSvcDemo")
            oapi_file = Path(tmp) / "openapi.json"
            oapi_file.write_text(json.dumps(_SPEC_V1), encoding="utf-8")

            contract = svc.inspect_file(oapi_file)
            self.assertEqual(contract.title, "Orders API")
            svc.save_contract(root, contract, name="orders_v1")

            # Non-overwrite enforced by default
            with self.assertRaises(ServiceValidationError):
                svc.save_contract(root, contract, name="orders_v1")

            reloaded = svc.load_contract(root, "orders_v1")
            self.assertEqual(reloaded.content_sha256(), contract.content_sha256())
            self.assertEqual([a.name for a in svc.list_contracts(root)], ["orders_v1"])

            # Generate & reload drafts
            res, _saved_drafts = svc.generate_and_save_drafts(
                root, "orders_v1", draft_set_name="orders_drafts_v1"
            )
            self.assertTrue(res.advisory_only)
            loaded_ds = svc.load_draft_set(root, "orders_drafts_v1")
            self.assertEqual(loaded_ds["contract_sha256"], contract.content_sha256())

            # Export unresolved template
            tmpl_path = Path(tmp) / "review_template.json"
            tmpl = svc.export_review_template(root, "orders_drafts_v1", output_path=tmpl_path)
            self.assertTrue(tmpl_path.is_file())
            self.assertTrue(all(d["decision"] == "unresolved" for d in tmpl["decisions"]))

            # Unresolved review rejected
            with self.assertRaises(ServiceApprovalError):
                svc.record_review(
                    root,
                    "orders_v1",
                    "orders_drafts_v1",
                    review_name="rev_v1",
                    reviewer_id="alice",
                    decisions=tmpl["decisions"],
                )

            # Explicit human approval succeeds and verifies freshness
            decisions = [{"draft_id": d["draft_id"], "decision": "approve"} for d in tmpl["decisions"]]
            rec, _saved_rev = svc.record_review(
                root,
                "orders_v1",
                "orders_drafts_v1",
                review_name="rev_v1",
                reviewer_id="alice",
                decisions=decisions,
            )
            loaded_rev = svc.load_review(
                root,
                "rev_v1",
                verify_against_contract="orders_v1",
                verify_against_draft_set="orders_drafts_v1",
            )
            self.assertEqual(loaded_rev.content_sha256(), rec.content_sha256())

            # Modifying contract invalidates previous review (fail-closed!)
            oapi_file.write_text(json.dumps(_SPEC_V2), encoding="utf-8")
            contract_v2 = svc.inspect_file(oapi_file)
            svc.save_contract(root, contract_v2, name="orders_v1", overwrite=True)
            with self.assertRaises(ServiceApprovalError):
                svc.load_review(root, "rev_v1", verify_against_contract="orders_v1")

            # Missing artifacts raise ServiceNotFoundError
            with self.assertRaises(ServiceNotFoundError):
                svc.load_contract(root, "missing_contract")
            with self.assertRaises(ServiceNotFoundError):
                svc.load_draft_set(root, "missing_drafts")
            with self.assertRaises(ServiceNotFoundError):
                svc.load_review(root, "missing_rev")

            # Existing requirements, bindings, runs directories remain empty/untouched
            for untouched in ("requirements", "bindings", "runs"):
                self.assertEqual(list((root / untouched).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
