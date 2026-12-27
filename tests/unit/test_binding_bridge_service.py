"""Unit and cross-process tests for M22.2 BindingBridgeService."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from featureguard.contracts import deserialize_import_bundle, serialize_import_bundle
from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import ProvenanceKind
from featureguard.services import (
    BindingBridgeService,
    ContractService,
    ServiceApprovalError,
    ServiceValidationError,
)
from featureguard.services.serialization import (
    DOMAIN_SERIALIZATION_VERSION,
    serialize_enrichment_result,
)
from featureguard.stateflow.enrichment import (
    CandidateLifecycleState,
    StateModelEnrichmentResult,
)
from featureguard.stateflow.models import ClaimSourceRef, StateModel, StateTransition

_SPEC_V1 = {
    "openapi": "3.0.3",
    "info": {"title": "Items API", "version": "1.0.0"},
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"}
        }
    },
    "paths": {
        "/items/{item_id}": {
            "post": {
                "security": [{"bearerAuth": []}],
                "parameters": [
                    {
                        "name": "item_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["name"],
                                "properties": {"name": {"type": "string"}},
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "OK"}},
            }
        }
    },
}

_SPEC_V2 = {
    **_SPEC_V1,
    "info": {"title": "Items API", "version": "2.0.0"},
}


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _seed_workspace(root: Path, base: Path) -> None:
    create_project(root, "BridgeDemo")
    oapi = base / "openapi.json"
    oapi.write_text(json.dumps(_SPEC_V1), encoding="utf-8")

    cs = ContractService()
    c = cs.inspect_file(oapi)
    cs.save_contract(root, c, name="items_v1")
    res, _ = cs.generate_and_save_drafts(root, "items_v1", draft_set_name="items_drafts")
    tmpl = cs.export_review_template(root, "items_drafts")
    decisions = [{"draft_id": d["draft_id"], "decision": "approve"} for d in tmpl["decisions"]]
    cs.record_review(
        root,
        "items_v1",
        "items_drafts",
        review_name="items_rev",
        reviewer_id="alice",
        decisions=decisions,
    )
    cs.import_approved_drafts(
        root,
        "items_v1",
        "items_drafts",
        review_name="items_rev",
        importer_id="bob",
        import_name="items_imp",
    )
    assert len(res.payload_drafts) > 0

    claim = ClaimSourceRef(
        requirement_id="REQ-001",
        claim_ref="claim-1",
        provenance=ProvenanceKind.EXPLICIT,
    )
    tr = StateTransition(
        transition_id="TR-UPDATE-ITEM",
        name="update_item",
        entity_name="Item",
        action_claim=claim,
    )
    model = StateModel(
        model_id="mod-items",
        spec_id="spec-items",
        entities=(),
        transitions=(tr,),
        invariants=(),
    )
    cand = StateModelEnrichmentResult(
        candidate_id="cand-items",
        parent_candidate_id=None,
        candidate_version=1,
        lifecycle_state=CandidateLifecycleState.GENERATED,
        model=model,
        validation=None,
    )
    save_artifact(
        root,
        ArtifactCategory.MODELS,
        "cand_items",
        serialize_enrichment_result(cand),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        overwrite=True,
    )


def _export_in_subprocess(root: Path, out_path: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    src_path = str(Path(__file__).resolve().parents[2] / "src")
    env["PYTHONPATH"] = src_path
    code = (
        "import sys; from featureguard.services import BindingBridgeService; "
        "BindingBridgeService().export_mapping_template("
        "sys.argv[1], candidate_name='cand_items', import_name='items_imp', "
        "contract_name='items_v1', output_path=sys.argv[2])"
    )
    return subprocess.run(
        [sys.executable, "-c", code, str(root), str(out_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class TestBindingBridgeService(unittest.TestCase):
    def test_success_cross_process_determinism_and_readonly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            _seed_workspace(root, base)
            before = _snapshot_tree(root)

            out1 = base / "tmpl1.json"
            out2 = base / "tmpl2.json"
            r1 = _export_in_subprocess(root, out1)
            r2 = _export_in_subprocess(root, out2)
            self.assertEqual(r1.returncode, 0, msg=r1.stderr)
            self.assertEqual(r2.returncode, 0, msg=r2.stderr)

            # Byte-identical deterministic output across separate processes
            self.assertEqual(out1.read_bytes(), out2.read_bytes())

            # Project files completely untouched
            self.assertEqual(_snapshot_tree(root), before)

            data = json.loads(out1.read_text(encoding="utf-8"))
            self.assertEqual(data["candidate_id"], "cand-items")
            self.assertEqual(len(data["operations"]), 1)
            op = data["operations"][0]
            self.assertEqual(op["path_param_names"], ["item_id"])
            self.assertEqual(op["security_schemes"][0]["name"], "bearerAuth")
            self.assertGreater(len(op["valid_payload_draft_ids"]), 0)
            self.assertEqual(len(data["decisions"]), 1)
            self.assertIsNone(data["decisions"][0]["decision"])
            self.assertIsNone(data["decisions"][0]["operation_id"])

            # Refuses existing output file
            svc = BindingBridgeService()
            with self.assertRaises(ServiceValidationError):
                svc.export_mapping_template(
                    root,
                    candidate_name="cand_items",
                    import_name="items_imp",
                    contract_name="items_v1",
                    output_path=out1,
                )

            # Refuses protected workspace subdirectories
            for protected in ("bindings", "approvals", "artifacts"):
                with self.assertRaises(ServiceValidationError):
                    svc.export_mapping_template(
                        root,
                        candidate_name="cand_items",
                        import_name="items_imp",
                        contract_name="items_v1",
                        output_path=root / protected / "bad.json",
                    )

    def test_fail_closed_edited_bundle_changed_draft_missing_review_and_stale(self) -> None:
        svc = BindingBridgeService()
        cs = ContractService()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            _seed_workspace(root, base)
            fail_out = base / "should_not_exist.json"

            # 1. Edited bundle WITH recomputed content_sha256 -> caught by rebuild check!
            imp_path = root / "artifacts" / "items_imp.json"
            orig_imp_bytes = imp_path.read_bytes()
            envelope = json.loads(orig_imp_bytes.decode("utf-8"))
            inner_key = "payload" if "payload" in envelope else None
            raw_bundle = envelope[inner_key] if inner_key else envelope
            bundle_obj = deserialize_import_bundle(raw_bundle)
            edited = dict(serialize_import_bundle(bundle_obj))
            edited["approved_assertion_drafts"] = []
            # Recompute inner content_sha256 to simulate a forged bundle
            temp_body = {k: v for k, v in edited.items() if k != "content_sha256"}
            import hashlib

            edited["content_sha256"] = hashlib.sha256(
                json.dumps(temp_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            if inner_key:
                envelope[inner_key] = edited
            else:
                envelope = edited
            imp_path.write_text(json.dumps(envelope), encoding="utf-8")
            with self.assertRaises(ServiceApprovalError):
                svc.export_mapping_template(
                    root,
                    candidate_name="cand_items",
                    import_name="items_imp",
                    contract_name="items_v1",
                    output_path=fail_out,
                )
            self.assertFalse(fail_out.exists())
            imp_path.write_bytes(orig_imp_bytes)

            # 2. Changed draft set -> caught by rebuild check!
            ds_path = root / "artifacts" / "items_drafts.json"
            orig_ds_bytes = ds_path.read_bytes()
            ds_env = json.loads(orig_ds_bytes.decode("utf-8"))
            ds_raw = ds_env["payload"] if "payload" in ds_env else ds_env
            ds_raw["warnings"] = ["tampered"]
            ds_path.write_text(json.dumps(ds_env), encoding="utf-8")
            with self.assertRaises(ServiceApprovalError):
                svc.export_mapping_template(
                    root,
                    candidate_name="cand_items",
                    import_name="items_imp",
                    contract_name="items_v1",
                    output_path=fail_out,
                )
            self.assertFalse(fail_out.exists())
            ds_path.write_bytes(orig_ds_bytes)

            # 3. Missing review record -> caught!
            rev_path = root / "approvals" / "items_rev.json"
            orig_rev_bytes = rev_path.read_bytes()
            rev_path.unlink()
            with self.assertRaises(ServiceApprovalError):
                svc.export_mapping_template(
                    root,
                    candidate_name="cand_items",
                    import_name="items_imp",
                    contract_name="items_v1",
                    output_path=fail_out,
                )
            self.assertFalse(fail_out.exists())
            rev_path.write_bytes(orig_rev_bytes)

            # 4. Stale contract -> caught!
            v2_file = base / "openapi_v2.json"
            v2_file.write_text(json.dumps(_SPEC_V2), encoding="utf-8")
            cs.save_contract(root, cs.inspect_file(v2_file), name="items_v1", overwrite=True)
            with self.assertRaises(ServiceApprovalError):
                svc.export_mapping_template(
                    root,
                    candidate_name="cand_items",
                    import_name="items_imp",
                    contract_name="items_v1",
                    output_path=fail_out,
                )
            self.assertFalse(fail_out.exists())


if __name__ == "__main__":
    unittest.main()
