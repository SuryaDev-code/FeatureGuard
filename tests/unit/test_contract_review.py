"""Unit tests for M20.7A immutable contract review records."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import unittest

from featureguard.contracts import (
    ContractDraftReviewRecord,
    ReviewDecisionKind,
    compute_draft_set_sha256,
    deserialize_review_record,
    export_review_template,
    normalize_openapi_document,
    parse_openapi_document,
    serialize_review_record,
    synthesize_contract_drafts,
    validate_review_decisions,
)


def _sample_contract_and_drafts():
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "Items API", "version": "1.0.0"},
        "paths": {
            "/items": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "properties": {"name": {"type": "string", "minLength": 1}},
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
    return contract, drafts


class TestContractReviewRecords(unittest.TestCase):
    def test_template_has_only_unresolved_decisions(self) -> None:
        _contract, drafts = _sample_contract_and_drafts()
        tmpl = export_review_template("drafts_v1", drafts)
        self.assertEqual(tmpl["draft_set_name"], "drafts_v1")
        self.assertEqual(tmpl["reviewer_id"], "")
        self.assertTrue(len(tmpl["decisions"]) > 0)
        self.assertTrue(all(d["decision"] == "unresolved" for d in tmpl["decisions"]))

    def test_valid_approve_reject_round_trip_and_determinism(self) -> None:
        contract, drafts = _sample_contract_and_drafts()
        tmpl = export_review_template("drafts_v1", drafts)
        decisions = [
            {
                "draft_id": d["draft_id"],
                "decision": "approve" if i == 0 else "reject",
                "note": "Checked by human",
            }
            for i, d in enumerate(tmpl["decisions"])
        ]
        ts = datetime(2026, 12, 25, 6, 0, 0, tzinfo=timezone.utc)
        rec = validate_review_decisions(
            "drafts_v1",
            drafts,
            contract_id=contract.contract_id,
            contract_sha256=contract.content_sha256(),
            reviewer_id="alice",
            decisions=decisions,
            reviewed_at=ts,
        )
        self.assertIsInstance(rec, ContractDraftReviewRecord)
        self.assertEqual(len(rec.approved_draft_ids()), 1)
        self.assertEqual(len(rec.rejected_draft_ids()), len(decisions) - 1)
        self.assertEqual(rec.decisions[0].decision, ReviewDecisionKind(rec.decisions[0].decision.value))

        ser = serialize_review_record(rec)
        reloaded = deserialize_review_record(ser)
        self.assertEqual(serialize_review_record(reloaded), ser)

        # Tampered content_sha256 rejected
        tampered = dict(ser, reviewer_id="mallory")
        with self.assertRaises(ValueError):
            deserialize_review_record(tampered)

    def test_rejects_unresolved_missing_duplicate_unknown_and_bad_digest(self) -> None:
        contract, drafts = _sample_contract_and_drafts()
        tmpl = export_review_template("drafts_v1", drafts)
        base_kw = {
            "contract_id": contract.contract_id,
            "contract_sha256": contract.content_sha256(),
            "reviewer_id": "alice",
        }

        # Unresolved rejected
        with self.assertRaises(ValueError):
            validate_review_decisions("drafts_v1", drafts, decisions=tmpl["decisions"], **base_kw)

        all_ok = [{"draft_id": d["draft_id"], "decision": "approve"} for d in tmpl["decisions"]]
        # Missing decision rejected
        with self.assertRaises(ValueError):
            validate_review_decisions("drafts_v1", drafts, decisions=all_ok[:-1], **base_kw)
        # Duplicate decision rejected
        with self.assertRaises(ValueError):
            validate_review_decisions("drafts_v1", drafts, decisions=[*all_ok, all_ok[0]], **base_kw)
        # Unknown draft_id rejected
        with self.assertRaises(ValueError):
            validate_review_decisions(
                "drafts_v1",
                drafts,
                decisions=[*all_ok, {"draft_id": "drf-unknown", "decision": "approve"}],
                **base_kw,
            )
        # Malformed fingerprint rejected
        with self.assertRaises(ValueError):
            validate_review_decisions(
                "drafts_v1",
                drafts,
                contract_id=contract.contract_id,
                contract_sha256="not-a-sha256",
                reviewer_id="alice",
                decisions=all_ok,
            )
        # Draft-set SHA changes if content changes
        modified = dict(drafts, warnings=["changed"])
        self.assertNotEqual(compute_draft_set_sha256(drafts), compute_draft_set_sha256(modified))


if __name__ == "__main__":
    unittest.main()
