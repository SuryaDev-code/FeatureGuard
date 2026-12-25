"""Unit tests for M20.6 deterministic schema-driven draft generation."""

from __future__ import annotations

import json
import unittest

from featureguard.contracts import (
    DraftApprovalStatus,
    DraftCategory,
    DraftGenerationLimits,
    normalize_openapi_document,
    parse_openapi_document,
    synthesize_contract_drafts,
)
from featureguard.oracle.models import AssertionKind


class TestContractSynthesizer(unittest.TestCase):
    def test_valid_boundary_negative_and_exclusive_zero_regression(self) -> None:
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "Student API", "version": "1.0.0"},
            "paths": {
                "/students": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["name", "score"],
                                        "properties": {
                                            "name": {"type": "string", "minLength": 2, "maxLength": 10},
                                            "score": {"type": "integer", "minimum": 0, "exclusiveMinimum": True, "maximum": 100},
                                            "role": {"type": "string", "enum": ["student", "ta"]},
                                            "nickname": {"type": "string", "nullable": True},
                                            "tags": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 3},
                                        },
                                    }
                                }
                            }
                        },
                        "responses": {
                            "201": {
                                "description": "Created",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "score": {"type": "integer", "minimum": 0, "exclusiveMinimum": True}
                                            },
                                        }
                                    }
                                },
                            }
                        },
                    }
                }
            },
        }
        contract = normalize_openapi_document(parse_openapi_document(json.dumps(doc)))
        r1 = synthesize_contract_drafts(contract)
        r2 = synthesize_contract_drafts(contract)
        self.assertEqual(r1.to_dict(), r2.to_dict())
        self.assertTrue(r1.advisory_only)
        self.assertTrue(all(d.approval_status is DraftApprovalStatus.PENDING_APPROVAL for d in r1.payload_drafts))
        self.assertTrue(all(a.approval_status is DraftApprovalStatus.PENDING_APPROVAL for a in r1.assertion_drafts))

        # Regression: minimum: 0, exclusiveMinimum: true means strictly > 0
        valid_draft = next(d for d in r1.payload_drafts if d.category is DraftCategory.VALID)
        self.assertGreater(valid_draft.payload["score"], 0)
        at_zero = next(d for d in r1.payload_drafts if d.constraint == "at_exclusive_minimum:score")
        self.assertIs(at_zero.category, DraftCategory.NEGATIVE)
        self.assertEqual(at_zero.payload["score"], 0)
        above_zero = next(d for d in r1.payload_drafts if d.constraint == "exclusive_minimum_valid:score")
        self.assertIs(above_zero.category, DraftCategory.BOUNDARY)
        self.assertEqual(above_zero.payload["score"], 1)

        # Draft assertions use NUMERIC_COMPARE 'gt' (not 'gte') for exclusive_minimum
        num_ast = next(a for a in r1.assertion_drafts if a.assertion_kind is AssertionKind.NUMERIC_COMPARE)
        self.assertEqual(num_ast.expected, {"op": "gt", "value": 0})

        # Missing required property negative drafts present
        constraints = {d.constraint for d in r1.payload_drafts}
        self.assertIn("missing_required:name", constraints)
        self.assertIn("missing_required:score", constraints)
        self.assertIn("invalid_enum:role", constraints)
        self.assertIn("nullable:nickname", constraints)
        self.assertIn("below_min_items:tags", constraints)

    def test_contradictory_schema_fails_closed_and_limits_enforced(self) -> None:
        bad_doc = {
            "openapi": "3.1.0",
            "info": {"title": "Bad", "version": "1.0"},
            "paths": {
                "/x": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"type": "integer", "minimum": 10, "maximum": 5}
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        res = synthesize_contract_drafts(normalize_openapi_document(parse_openapi_document(json.dumps(bad_doc))))
        self.assertEqual(res.payload_drafts, ())
        self.assertTrue(any("Contradictory" in w for w in res.warnings))

        lim_doc = {
            "openapi": "3.1.0",
            "info": {"title": "Lim", "version": "1.0"},
            "paths": {
                "/y": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["a", "b", "c"],
                                        "properties": {
                                            "a": {"type": "string", "minLength": 1, "maxLength": 5},
                                            "b": {"type": "integer", "minimum": 0, "maximum": 10},
                                            "c": {"type": "boolean"},
                                        },
                                    }
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        lim_res = synthesize_contract_drafts(
            normalize_openapi_document(parse_openapi_document(json.dumps(lim_doc))),
            limits=DraftGenerationLimits(max_drafts_per_operation=3),
        )
        self.assertTrue(lim_res.truncated)
        self.assertEqual(len(lim_res.payload_drafts), 3)


if __name__ == "__main__":
    unittest.main()
