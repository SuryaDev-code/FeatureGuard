"""Unit & security tests for M20.4 bounded OpenAPI parser & internal $ref resolver."""

from __future__ import annotations

import json
import unittest

from featureguard.contracts import (
    ContractIssueSeverity,
    ContractLimits,
    OpenAPIParseError,
    parse_openapi_document,
    resolve_internal_pointer,
)


class TestOpenAPIParser(unittest.TestCase):
    def test_valid_openapi_30_and_31_with_internal_refs_and_escapes(self) -> None:
        doc30 = {
            "openapi": "3.0.3",
            "info": {"title": "Test", "version": "1.0.0"},
            "paths": {
                "/users": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {"$ref": "#/components/schemas/User~1Profile"}
                                    }
                                },
                            }
                        }
                    }
                }
            },
            "components": {
                "schemas": {
                    "User/Profile": {"type": "object", "properties": {"id": {"type": "string"}}}
                }
            },
        }
        res = parse_openapi_document(json.dumps(doc30).encode("utf-8"))
        self.assertTrue(res.is_valid)
        self.assertEqual(res.openapi_version, "3.0.3")
        self.assertIn("#/components/schemas/User~1Profile", res.resolved_refs)
        self.assertEqual(
            resolve_internal_pointer(doc30, "#/components/schemas/User~1Profile")["type"],
            "object",
        )

        doc31 = {
            "openapi": "3.1.0",
            "info": {"title": "Test 3.1", "version": "1.0.0"},
            "paths": {},
        }
        self.assertTrue(parse_openapi_document(json.dumps(doc31)).is_valid)

    def test_security_rejections_and_adversarial_inputs(self) -> None:
        # Duplicate keys
        with self.assertRaises(OpenAPIParseError):
            parse_openapi_document('{"openapi":"3.1.0","openapi":"3.0.0","info":{"title":"x","version":"1"},"paths":{}}')
        # NaN / Infinity
        with self.assertRaises(OpenAPIParseError):
            parse_openapi_document('{"openapi":"3.1.0","info":{"title":"x","version":"1"},"paths":{},"x":NaN}')
        # Invalid UTF-8
        with self.assertRaises(OpenAPIParseError):
            parse_openapi_document(b"\xff\xfe\x00")
        # Oversized document
        with self.assertRaises(OpenAPIParseError):
            parse_openapi_document(" " * 64, limits=ContractLimits(max_document_bytes=16))
        # Deep nesting
        deep = "{" * 10 + "}" * 10
        with self.assertRaises(OpenAPIParseError):
            parse_openapi_document(deep, limits=ContractLimits(max_nesting_depth=2))
        # Unsupported version
        with self.assertRaises(OpenAPIParseError):
            parse_openapi_document(json.dumps({"openapi": "2.0", "info": {"title": "x", "version": "1"}, "paths": {}}))
        # External URL & file $ref blocked
        ext_doc = {
            "openapi": "3.0.3",
            "info": {"title": "Ext", "version": "1"},
            "paths": {"/a": {"get": {"$ref": "https://evil.example/schema.json"}}},
        }
        res_ext = parse_openapi_document(json.dumps(ext_doc))
        self.assertFalse(res_ext.is_valid)
        self.assertIn("EXTERNAL_REF_BLOCKED", {i.code for i in res_ext.issues})
        # Missing & invalid escape refs
        miss_doc = {
            "openapi": "3.0.3",
            "info": {"title": "Miss", "version": "1"},
            "paths": {"/a": {"get": {"$ref": "#/components/schemas/Nope"}}},
        }
        self.assertIn("INVALID_REF", {i.code for i in parse_openapi_document(json.dumps(miss_doc)).issues})
        with self.assertRaises(OpenAPIParseError):
            resolve_internal_pointer({}, "#/components/bad~2escape")

    def test_circular_ref_and_depth_exhaustion(self) -> None:
        cyc_doc = {
            "openapi": "3.1.0",
            "info": {"title": "Cyc", "version": "1"},
            "paths": {},
            "components": {
                "schemas": {
                    "Node": {
                        "type": "object",
                        "properties": {"next": {"$ref": "#/components/schemas/Node"}},
                    }
                }
            },
        }
        res = parse_openapi_document(json.dumps(cyc_doc))
        self.assertTrue(res.is_valid)
        self.assertIn("#/components/schemas/Node", res.circular_refs)
        self.assertTrue(any(i.severity is ContractIssueSeverity.WARNING for i in res.issues))

        chain = {
            "openapi": "3.1.0",
            "info": {"title": "Chain", "version": "1"},
            "paths": {},
            "components": {
                "schemas": {
                    "A": {"$ref": "#/components/schemas/B"},
                    "B": {"$ref": "#/components/schemas/C"},
                    "C": {"type": "string"},
                }
            },
        }
        res_lim = parse_openapi_document(json.dumps(chain), limits=ContractLimits(max_ref_depth=1))
        self.assertFalse(res_lim.is_valid)
        self.assertIn("REF_DEPTH_EXCEEDED", {i.code for i in res_lim.issues})

    def test_yaml_handling(self) -> None:
        try:
            import yaml  # noqa: F401

            yaml_installed = True
        except ImportError:
            yaml_installed = False

        sample_yaml = "openapi: '3.1.0'\ninfo:\n  title: Y\n  version: '1'\npaths: {}\n"
        if yaml_installed:
            res = parse_openapi_document(sample_yaml, source_format="yaml")
            self.assertTrue(res.is_valid)
            # Duplicate YAML key rejected
            with self.assertRaises(OpenAPIParseError):
                parse_openapi_document("openapi: '3.1.0'\nopenapi: '3.0.0'\ninfo:\n  title: Y\n  version: '1'\npaths: {}\n", source_format="yaml")
            # Arbitrary Python object tag rejected
            with self.assertRaises(OpenAPIParseError):
                parse_openapi_document("!!python/object/apply:os.system ['echo hi']", source_format="yaml")
        else:
            with self.assertRaises(OpenAPIParseError):
                parse_openapi_document(sample_yaml, source_format="yaml")

    def test_hardening_deep_json_diamond_dag_and_rfc6901_array_indexes(self) -> None:
        # 2,000-level deeply nested JSON raises controlled OpenAPIParseError (no RecursionError)
        deep_2000 = "[" * 2000 + "]" * 2000
        with self.assertRaises(OpenAPIParseError):
            parse_openapi_document(deep_2000)

        # Quoted brackets inside strings do NOT trigger false nesting limit error
        doc_str = json.dumps({"openapi": "3.1.0", "info": {"title": "{{{{{{[[[", "version": "1"}, "paths": {}})
        self.assertTrue(parse_openapi_document(doc_str, limits=ContractLimits(max_nesting_depth=4)).is_valid)

        # RFC 6901 ASCII array-index validation
        arr_root = {"items": ["zero", "one"]}
        self.assertEqual(resolve_internal_pointer(arr_root, "#/items/0"), "zero")
        self.assertEqual(resolve_internal_pointer(arr_root, "#/items/1"), "one")
        for bad_idx in ("#/items/01", "#/items/-1", "#/items/²", "#/items/٠", "#/items/abc"):
            with self.assertRaises(OpenAPIParseError, msg=bad_idx):
                resolve_internal_pointer(arr_root, bad_idx)

        # Diamond $ref DAG of depth 16 finishes instantaneously and preserves depth check
        schemas: dict[str, object] = {"Leaf": {"type": "string"}}
        for i in range(15, 0, -1):
            nxt = "Leaf" if i == 15 else f"N{i + 1}"
            schemas[f"N{i}"] = {
                "type": "object",
                "properties": {
                    "a": {"$ref": f"#/components/schemas/{nxt}"},
                    "b": {"$ref": f"#/components/schemas/{nxt}"},
                },
            }
        diamond = {
            "openapi": "3.1.0",
            "info": {"title": "Diamond", "version": "1"},
            "paths": {"/d": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/N1"}}}}}}}},
            "components": {"schemas": schemas},
        }
        res_ok = parse_openapi_document(json.dumps(diamond), limits=ContractLimits(max_ref_depth=20))
        self.assertTrue(res_ok.is_valid)
        res_too_deep = parse_openapi_document(json.dumps(diamond), limits=ContractLimits(max_ref_depth=5))
        self.assertFalse(res_too_deep.is_valid)
        self.assertIn("REF_DEPTH_EXCEEDED", {i.code for i in res_too_deep.issues})

    def test_yaml_alias_bomb_and_recursion_when_installed(self) -> None:
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("PyYAML not installed; YAML security tests require optional PyYAML.")

        # Classic nested alias bomb with far fewer than 64 alias syntax events
        bomb = (
            "openapi: '3.1.0'\n"
            "info:\n  title: Bomb\n  version: '1'\n"
            "paths: {}\n"
            "x-a: &a ['x', 'x', 'x', 'x']\n"
            "x-b: &b [*a, *a, *a, *a]\n"
            "x-c: &c [*b, *b, *b, *b]\n"
            "x-d: &d [*c, *c, *c, *c]\n"
            "x-e: &e [*d, *d, *d, *d]\n"
            "x-f: &f [*e, *e, *e, *e]\n"
        )
        with self.assertRaises(OpenAPIParseError):
            parse_openapi_document(bomb, source_format="yaml", limits=ContractLimits(max_yaml_aliases=64, max_yaml_nodes=500))

        # Recursive YAML alias rejected cleanly
        rec = "openapi: '3.1.0'\ninfo:\n  title: R\n  version: '1'\npaths: {}\nx-self: &s\n  loop: *s\n"
        with self.assertRaises(OpenAPIParseError):
            parse_openapi_document(rec, source_format="yaml")


if __name__ == "__main__":
    unittest.main()
