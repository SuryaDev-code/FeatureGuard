"""Unit and cross-process tests for M22.3 record_mapping and load_mapping."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from featureguard.contracts import serialize_binding_mapping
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

_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Orders API", "version": "1.0.0"},
    "components": {
        "securitySchemes": {
            "apiKeyHeader": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
        }
    },
    "paths": {
        "/orders/{order_id}": {
            "post": {
                "security": [{"apiKeyHeader": []}],
                "parameters": [
                    {"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}
                ],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["qty"],
                                "properties": {"qty": {"type": "integer", "minimum": 1}},
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "OK"}},
            }
        }
    },
}


def _seed(root: Path, base: Path) -> None:
    create_project(root, "M223Demo")
    oapi = base / "openapi.json"
    oapi.write_text(json.dumps(_SPEC), encoding="utf-8")

    cs = ContractService()
    cs.save_contract(root, cs.inspect_file(oapi), name="orders_v1")
    cs.generate_and_save_drafts(root, "orders_v1", draft_set_name="orders_drafts")
    tmpl = cs.export_review_template(root, "orders_drafts")
    cs.record_review(
        root,
        "orders_v1",
        "orders_drafts",
        review_name="orders_rev",
        reviewer_id="alice",
        decisions=[{"draft_id": d["draft_id"], "decision": "approve"} for d in tmpl["decisions"]],
    )
    cs.import_approved_drafts(
        root,
        "orders_v1",
        "orders_drafts",
        review_name="orders_rev",
        importer_id="bob",
        import_name="orders_imp",
    )
    tr = StateTransition(
        transition_id="TR-UPDATE-ORDER",
        name="update_order",
        entity_name="Order",
        action_claim=ClaimSourceRef(
            requirement_id="REQ-001",
            claim_ref="claim-1",
            provenance=ProvenanceKind.EXPLICIT,
        ),
    )
    cand = StateModelEnrichmentResult(
        candidate_id="cand-orders",
        parent_candidate_id=None,
        candidate_version=1,
        lifecycle_state=CandidateLifecycleState.GENERATED,
        model=StateModel(
            model_id="mod-orders",
            spec_id="spec-orders",
            entities=(),
            transitions=(tr,),
            invariants=(),
        ),
        validation=None,
    )
    save_artifact(
        root,
        ArtifactCategory.MODELS,
        "cand_orders",
        serialize_enrichment_result(cand),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        overwrite=True,
    )


def _filled(tmpl: dict, *, op_idx: int = 0, **overrides) -> dict:
    out = json.loads(json.dumps(tmpl))
    op = out["operations"][op_idx]
    dec = out["decisions"][0]
    dec["decision"] = "mapped"
    dec["operation_id"] = op["operation_id"]
    dec["payload_draft_id"] = op["valid_payload_draft_ids"][0]
    dec["path_params"] = {"order_id": "{{order_id}}"}
    dec.update(overrides)
    return out


class TestBindingBridgeRecord(unittest.TestCase):
    def test_rules_1_to_10_and_cross_process_and_existing_review_preserved(self) -> None:
        svc = BindingBridgeService()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            _seed(root, base)

            tmpl_path = base / "tmpl.json"
            tmpl = svc.export_mapping_template(
                root,
                candidate_name="cand_orders",
                import_name="orders_imp",
                contract_name="orders_v1",
                output_path=tmpl_path,
            )

            def _write(obj: dict, name: str = "filled.json") -> Path:
                p = base / name
                p.write_text(json.dumps(obj), encoding="utf-8")
                return p

            valid_path = _write(_filled(tmpl))

            # Rule 1: confirm must be True
            with self.assertRaises(ServiceApprovalError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=valid_path,
                    reviewer_id="alice",
                    record_name="map_bad",
                    confirm=False,
                )

            # Rule 2: edited identity field rejected
            bad_id = _filled(tmpl)
            bad_id["contract_sha256"] = "0" * 64
            with self.assertRaises(ServiceApprovalError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=_write(bad_id, "bad_id.json"),
                    reviewer_id="alice",
                    record_name="map_bad",
                    confirm=True,
                )

            # Rule 3: duplicate JSON keys rejected
            dup_path = base / "dup.json"
            dup_path.write_text('{"a": 1, "a": 2}', encoding="utf-8")
            with self.assertRaises(ServiceValidationError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=dup_path,
                    reviewer_id="alice",
                    record_name="map_bad",
                    confirm=True,
                )

            # Rule 4: null decision rejected
            with self.assertRaises(ServiceApprovalError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=tmpl_path,
                    reviewer_id="alice",
                    record_name="map_bad",
                    confirm=True,
                )

            # Rule 5: unknown operation_id rejected
            with self.assertRaises(ServiceValidationError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=_write(_filled(tmpl, operation_id="op-unknown"), "bad_op.json"),
                    reviewer_id="alice",
                    record_name="map_bad",
                    confirm=True,
                )

            # Rule 6: missing/invalid payload_draft_id rejected
            with self.assertRaises(ServiceValidationError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=_write(_filled(tmpl, payload_draft_id=None), "bad_pd.json"),
                    reviewer_id="alice",
                    record_name="map_bad",
                    confirm=True,
                )

            # Rule 7: mismatched path_params keys rejected
            with self.assertRaises(ServiceValidationError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=_write(_filled(tmpl, path_params={}), "bad_pp.json"),
                    reviewer_id="alice",
                    record_name="map_bad",
                    confirm=True,
                )

            # Rule 8a: literal apiKey header matching security scheme rejected
            with self.assertRaises(ServiceValidationError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=_write(_filled(tmpl, headers={"X-API-Key": "secret-val"}), "bad_sec.json"),
                    reviewer_id="alice",
                    record_name="map_bad",
                    confirm=True,
                )

            # Rule 8b + 9: missing credential is allowed with warning; persisted without overwrite
            rec, _saved, warnings = svc.record_mapping(
                root,
                candidate_name="cand_orders",
                import_name="orders_imp",
                contract_name="orders_v1",
                filled_template_path=valid_path,
                reviewer_id="alice",
                record_name="map_v1",
                confirm=True,
            )
            self.assertEqual(len(warnings), 1)
            self.assertIn("security scheme", warnings[0])

            # Non-overwrite enforced
            with self.assertRaises(ServiceValidationError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=valid_path,
                    reviewer_id="alice",
                    record_name="map_v1",
                    confirm=True,
                )

            # Cross-process load_mapping round trip matches exact serialized record
            env = os.environ.copy()
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
            sub = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import json, sys; from featureguard.services import BindingBridgeService; "
                        "from featureguard.contracts import serialize_binding_mapping; "
                        "r = BindingBridgeService().load_mapping(sys.argv[1], 'map_v1'); "
                        "print(json.dumps(serialize_binding_mapping(r)))"
                    ),
                    str(root),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(sub.returncode, 0, msg=sub.stderr)
            self.assertEqual(json.loads(sub.stdout), serialize_binding_mapping(rec))

            # Proof that existing approvals/ review is still found after mapping record is saved!
            out2 = base / "tmpl2.json"
            svc.export_mapping_template(
                root,
                candidate_name="cand_orders",
                import_name="orders_imp",
                contract_name="orders_v1",
                output_path=out2,
            )
            self.assertTrue(out2.is_file())

            # Rule 10: tampered mapping record fails load_mapping
            mp = root / "approvals" / "map_v1.json"
            obj = json.loads(mp.read_text(encoding="utf-8"))
            target = obj["payload"] if "payload" in obj else obj
            target["reviewer_id"] = "mallory"
            mp.write_text(json.dumps(obj), encoding="utf-8")
            with self.assertRaises(ServiceValidationError):
                svc.load_mapping(root, "map_v1")

    def test_case_colliding_header_names_rejected(self) -> None:
        from featureguard.contracts import MappingDecision, MappingDecisionKind

        with self.assertRaises(ValueError):
            MappingDecision(
                transition_id="TR-1",
                decision=MappingDecisionKind.MAPPED,
                operation_id="op-1",
                headers={"X-Key": "{{a}}", "x-key": "{{b}}"},
            )

    def test_apikey_name_checked_in_both_headers_and_query_regardless_of_location(self) -> None:
        from featureguard.services.binding_bridge_service import _check_operation_security

        op_header_key = {
            "operation_id": "op-1",
            "security_schemes": [
                {"name": "k", "scheme_type": "apiKey", "location": "header", "header_or_param_name": "X-Custom-Key"}
            ],
        }
        # Literal in WRONG location (query_params) must be rejected without echoing secret
        with self.assertRaises(ServiceValidationError) as ctx:
            _check_operation_security(op_header_key, {}, {"x-custom-key": "top-secret-lit"})
        self.assertNotIn("top-secret-lit", str(ctx.exception))

        # Placeholder in WRONG location does NOT count as mapped -> still warns
        warns = _check_operation_security(op_header_key, {}, {"x-custom-key": "{{MY_KEY}}"})
        self.assertEqual(len(warns), 1)

        # Cookie scheme: literal in query carrying the key's name must be rejected
        op_cookie = {
            "operation_id": "op-2",
            "security_schemes": [
                {"name": "c", "scheme_type": "apiKey", "location": "cookie", "header_or_param_name": "sid"}
            ],
        }
        with self.assertRaises(ServiceValidationError) as ctx2:
            _check_operation_security(op_cookie, {}, {"SID": "cookie-secret"})
        self.assertNotIn("cookie-secret", str(ctx2.exception))
        with self.assertRaises(ServiceValidationError) as ctx3:
            _check_operation_security(op_cookie, {"sid": "cookie-secret"}, {})
        self.assertNotIn("cookie-secret", str(ctx3.exception))

    def test_missing_transition_decision_rejected(self) -> None:
        svc = BindingBridgeService()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            _seed(root, base)
            tmpl = svc.export_mapping_template(
                root,
                candidate_name="cand_orders",
                import_name="orders_imp",
                contract_name="orders_v1",
                output_path=base / "t.json",
            )
            empty = dict(tmpl, decisions=[])
            p = base / "empty.json"
            p.write_text(json.dumps(empty), encoding="utf-8")
            with self.assertRaises(ServiceValidationError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=p,
                    reviewer_id="alice",
                    record_name="map_miss",
                    confirm=True,
                )

    def test_duplicate_transition_decision_rejected(self) -> None:
        svc = BindingBridgeService()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            _seed(root, base)
            tmpl = svc.export_mapping_template(
                root,
                candidate_name="cand_orders",
                import_name="orders_imp",
                contract_name="orders_v1",
                output_path=base / "t.json",
            )
            filled = _filled(tmpl)
            filled["decisions"].append(dict(filled["decisions"][0]))
            p = base / "dup_t.json"
            p.write_text(json.dumps(filled), encoding="utf-8")
            with self.assertRaises(ServiceValidationError):
                svc.record_mapping(
                    root,
                    candidate_name="cand_orders",
                    import_name="orders_imp",
                    contract_name="orders_v1",
                    filled_template_path=p,
                    reviewer_id="alice",
                    record_name="map_dup",
                    confirm=True,
                )

    def test_query_apikey_literal_rejected_without_value_leak(self) -> None:
        from featureguard.services.binding_bridge_service import _check_operation_security

        op_query_key = {
            "operation_id": "op-q",
            "security_schemes": [
                {"name": "qk", "scheme_type": "apiKey", "location": "query", "header_or_param_name": "api_key"}
            ],
        }
        with self.assertRaises(ServiceValidationError) as ctx:
            _check_operation_security(op_query_key, {}, {"api_key": "raw-query-secret"})
        self.assertNotIn("raw-query-secret", str(ctx.exception))

    def test_bearer_literal_rejected_without_value_leak(self) -> None:
        from featureguard.services.binding_bridge_service import _check_operation_security

        op_bearer = {
            "operation_id": "op-b",
            "security_schemes": [
                {"name": "b", "scheme_type": "http", "http_scheme": "bearer"}
            ],
        }
        with self.assertRaises(ServiceValidationError) as ctx:
            _check_operation_security(op_bearer, {"Authorization": "Bearer raw-jwt-token"}, {})
        self.assertNotIn("raw-jwt-token", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
