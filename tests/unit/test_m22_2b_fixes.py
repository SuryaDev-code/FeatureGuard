"""TDD regression tests for M22.2b (apiKey location + all ArtifactCategory output blocking)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.contracts import (
    CONTRACT_SCHEMA_VERSION,
    ContractSecurityScheme,
    OpenAPIContract,
    SecuritySchemeType,
    deserialize_contract,
    normalize_openapi_document,
    parse_openapi_document,
)
from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import ProvenanceKind
from featureguard.services import (
    BindingBridgeService,
    ContractService,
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


def _api_key_spec(loc: str) -> dict:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Key API", "version": "1.0.0"},
        "components": {
            "securitySchemes": {
                "apiKeyAuth": {"type": "apiKey", "in": loc, "name": "X-API-Key"},
                "bearerAuth": {"type": "http", "scheme": "bearer"},
            }
        },
        "paths": {
            "/ping": {
                "get": {
                    "security": [{"apiKeyAuth": []}],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }


class TestM222bFixes(unittest.TestCase):
    def test_fix1_apikey_location_normalized_serialized_and_backward_compat(self) -> None:
        # Backward compat: old-format payload without 'location' preserves exact hash
        old_payload = {
            "schema_version": CONTRACT_SCHEMA_VERSION,
            "contract_id": "ctr-legacy000001",
            "openapi_version": "3.0.3",
            "title": "Legacy API",
            "version": "1.0.0",
            "source_format": "json",
            "operations": [],
            "schemas": {},
            "security_schemes": [
                {
                    "name": "legacyKey",
                    "scheme_type": "apiKey",
                    "http_scheme": None,
                    "header_or_param_name": "X-Key",
                }
            ],
            "issues": [],
        }
        expected_sha = hashlib.sha256(
            json.dumps(old_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        old_with_sha = dict(old_payload, content_sha256=expected_sha)
        reloaded: OpenAPIContract = deserialize_contract(old_with_sha)
        self.assertEqual(reloaded.content_sha256(), expected_sha)
        self.assertNotIn("location", reloaded.security_schemes[0].to_dict())

        # Normalizer populates location for apiKey schemes only
        for loc in ("header", "query", "cookie"):
            c = normalize_openapi_document(parse_openapi_document(json.dumps(_api_key_spec(loc))))
            by_name = {s.name: s for s in c.security_schemes}
            self.assertEqual(by_name["apiKeyAuth"].location, loc)
            self.assertEqual(by_name["apiKeyAuth"].to_dict()["location"], loc)
            self.assertIsNone(by_name["bearerAuth"].location)
            self.assertNotIn("location", by_name["bearerAuth"].to_dict())

        # Direct model rejects invalid location
        with self.assertRaises(ValueError):
            ContractSecurityScheme(
                name="bad",
                scheme_type=SecuritySchemeType.API_KEY,
                header_or_param_name="X-Bad",
                location="body",
            )

    def test_fix2_refuses_output_in_every_artifact_category_and_keeps_location(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            create_project(root, "M222bDemo")
            oapi = base / "openapi.json"
            oapi.write_text(json.dumps(_api_key_spec("header")), encoding="utf-8")

            cs = ContractService()
            cs.save_contract(root, cs.inspect_file(oapi), name="key_v1")
            cs.generate_and_save_drafts(root, "key_v1", draft_set_name="key_drafts")
            tmpl = cs.export_review_template(root, "key_drafts")
            cs.record_review(
                root,
                "key_v1",
                "key_drafts",
                review_name="key_rev",
                reviewer_id="alice",
                decisions=[{"draft_id": d["draft_id"], "decision": "approve"} for d in tmpl["decisions"]],
            )
            cs.import_approved_drafts(
                root,
                "key_v1",
                "key_drafts",
                review_name="key_rev",
                importer_id="bob",
                import_name="key_imp",
            )

            tr = StateTransition(
                transition_id="TR-PING",
                name="ping",
                entity_name="System",
                action_claim=ClaimSourceRef(
                    requirement_id="REQ-001",
                    claim_ref="claim-1",
                    provenance=ProvenanceKind.EXPLICIT,
                ),
            )
            cand = StateModelEnrichmentResult(
                candidate_id="cand-key",
                parent_candidate_id=None,
                candidate_version=1,
                lifecycle_state=CandidateLifecycleState.GENERATED,
                model=StateModel(
                    model_id="mod-key",
                    spec_id="spec-key",
                    entities=(),
                    transitions=(tr,),
                    invariants=(),
                ),
                validation=None,
            )
            save_artifact(
                root,
                ArtifactCategory.MODELS,
                "cand_key",
                serialize_enrichment_result(cand),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=True,
            )

            svc = BindingBridgeService()
            # Refuse EVERY ArtifactCategory directory
            for cat in ArtifactCategory:
                with self.assertRaises(ServiceValidationError, msg=f"Should refuse {cat.value}/"):
                    svc.export_mapping_template(
                        root,
                        candidate_name="cand_key",
                        import_name="key_imp",
                        contract_name="key_v1",
                        output_path=root / cat.value / "bad.json",
                    )

            # Template security_schemes includes apiKey location
            out = base / "mapping.json"
            result = svc.export_mapping_template(
                root,
                candidate_name="cand_key",
                import_name="key_imp",
                contract_name="key_v1",
                output_path=out,
            )
            self.assertEqual(result["operations"][0]["security_schemes"][0]["location"], "header")


if __name__ == "__main__":
    unittest.main()
