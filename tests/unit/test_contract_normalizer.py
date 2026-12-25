"""Unit tests for M20.5 deterministic OpenAPI 3.0.x / 3.1.x normalizer."""

from __future__ import annotations

import json
import unittest

from featureguard.contracts import (
    ContractIssueSeverity,
    ContractLimits,
    normalize_openapi_document,
    parse_openapi_document,
    serialize_contract,
)


class TestOpenAPINormalizer(unittest.TestCase):
    def test_openapi_30_nullable_exclusive_bounds_and_secret_example_stripping(self) -> None:
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "Student API", "version": "1.0.0"},
            "paths": {
                "/students": {
                    "post": {
                        "summary": "Create student",
                        "tags": ["students"],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Student"}
                                }
                            }
                        },
                        "responses": {
                            "201": {
                                "description": "Created",
                                "content": {
                                    "application/json": {
                                        "schema": {"$ref": "#/components/schemas/Student"}
                                    }
                                },
                            }
                        },
                    }
                }
            },
            "components": {
                "schemas": {
                    "Student": {
                        "type": "object",
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1, "example": "SUPER_SECRET_EXAMPLE"},
                            "nickname": {"type": "string", "nullable": True},
                            "age": {"type": "integer", "minimum": 0, "exclusiveMinimum": True, "maximum": 120},
                        },
                    }
                }
            },
        }
        parsed = parse_openapi_document(json.dumps(doc))
        c1 = normalize_openapi_document(parsed)
        c2 = normalize_openapi_document(parsed)
        self.assertEqual(c1.content_sha256(), c2.content_sha256())
        self.assertEqual(serialize_contract(c1), serialize_contract(c2))
        self.assertEqual(len(c1.operations), 1)
        student = dict(c1.schemas)["Student"]
        props = dict(student.properties)
        self.assertTrue(props["nickname"].nullable)
        self.assertIsNone(props["age"].minimum)
        self.assertEqual(props["age"].exclusive_minimum, 0)
        self.assertEqual(props["age"].maximum, 120)
        self.assertIsNone(props["age"].exclusive_maximum)
        # Sensitive examples never appear in serialized output
        self.assertNotIn("SUPER_SECRET_EXAMPLE", json.dumps(serialize_contract(c1)))

    def test_openapi_31_union_nullable_and_numeric_exclusive_bounds(self) -> None:
        doc = {
            "openapi": "3.1.0",
            "info": {"title": "API 3.1", "version": "2.0.0"},
            "paths": {},
            "components": {
                "schemas": {
                    "Item": {
                        "type": "object",
                        "properties": {
                            "label": {"type": ["string", "null"]},
                            "price": {"type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 1000},
                            "tags": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 5},
                        },
                    }
                }
            },
        }
        c = normalize_openapi_document(parse_openapi_document(json.dumps(doc)))
        props = dict(dict(c.schemas)["Item"].properties)
        self.assertTrue(props["label"].nullable)
        self.assertEqual(props["label"].json_types, ("null", "string"))
        self.assertIsNone(props["price"].minimum)
        self.assertEqual(props["price"].exclusive_minimum, 0)
        self.assertIsNone(props["price"].maximum)
        self.assertEqual(props["price"].exclusive_maximum, 1000)
        self.assertEqual(props["tags"].min_items, 1)
        self.assertEqual(props["tags"].max_items, 5)

    def test_allof_compatible_merge_and_conflict_detection(self) -> None:
        doc = {
            "openapi": "3.1.0",
            "info": {"title": "AllOf", "version": "1.0.0"},
            "paths": {},
            "components": {
                "schemas": {
                    "Base": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {"id": {"type": "string"}},
                    },
                    "Extended": {
                        "allOf": [
                            {"$ref": "#/components/schemas/Base"},
                            {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}},
                        ]
                    },
                    "Conflict": {
                        "allOf": [
                            {"type": "string"},
                            {"type": "integer"},
                        ]
                    },
                    "Node": {
                        "type": "object",
                        "properties": {"next": {"$ref": "#/components/schemas/Node"}},
                    },
                }
            },
        }
        c = normalize_openapi_document(parse_openapi_document(json.dumps(doc)))
        schemas = dict(c.schemas)
        self.assertEqual(schemas["Extended"].required, ("id", "name"))
        self.assertEqual(dict(schemas["Extended"].properties).keys(), {"id", "name"})
        self.assertTrue(dict(schemas["Node"].properties)["next"].is_circular)
        conflicts = [i for i in c.issues if i.code == "ALLOF_CONFLICT"]
        self.assertEqual(len(conflicts), 1)
        self.assertIs(conflicts[0].severity, ContractIssueSeverity.ERROR)

    def test_limits_enforced(self) -> None:
        doc = {
            "openapi": "3.1.0",
            "info": {"title": "Lim", "version": "1.0"},
            "paths": {f"/p{i}": {"get": {"responses": {"200": {"description": "ok"}}}} for i in range(5)},
        }
        lim = ContractLimits(max_operations=2)
        c = normalize_openapi_document(parse_openapi_document(json.dumps(doc), limits=lim), limits=lim)
        self.assertEqual(len(c.operations), 2)
        self.assertIn("OPERATIONS_TRUNCATED", {i.code for i in c.issues})

    def test_exclusive_bounds_tie_breaking_allof_conflict_and_orphan_warning(self) -> None:
        doc = {
            "openapi": "3.1.0",
            "info": {"title": "Bounds", "version": "1.0"},
            "paths": {},
            "components": {
                "schemas": {
                    # Equal inclusive & exclusive lower bound -> exclusive wins
                    "TieLower": {"type": "number", "minimum": 5, "exclusiveMinimum": 5},
                    # AllOf with exclusiveMinimum=5 and maximum=5 -> empty range (ALLOF_CONFLICT)
                    "EmptyRange": {
                        "allOf": [
                            {"type": "number", "exclusiveMinimum": 5},
                            {"type": "number", "maximum": 5},
                        ]
                    },
                    # OpenAPI 3.0 orphan exclusiveMinimum=true without minimum
                    "Orphan": {"type": "integer", "exclusiveMinimum": True},
                }
            },
        }
        c = normalize_openapi_document(parse_openapi_document(json.dumps(doc)))
        schemas = dict(c.schemas)
        self.assertIsNone(schemas["TieLower"].minimum)
        self.assertEqual(schemas["TieLower"].exclusive_minimum, 5)
        self.assertIn("ALLOF_CONFLICT", {i.code for i in c.issues})
        self.assertIn("ORPHAN_EXCLUSIVE_BOUND", {i.code for i in c.issues})
        # Round-trip preserves exclusive bounds accurately
        rt = serialize_contract(c)
        from featureguard.contracts import deserialize_contract

        loaded = deserialize_contract(rt)
        self.assertEqual(dict(loaded.schemas)["TieLower"].exclusive_minimum, 5)
        self.assertIsNone(dict(loaded.schemas)["TieLower"].minimum)


if __name__ == "__main__":
    unittest.main()
