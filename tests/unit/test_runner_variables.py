"""Unit tests for the pure-Python runner variable substitution and extraction engine."""

import copy
import unittest

from featureguard.runner.variables import (
    MissingVariableError,
    UnsupportedVariableValueError,
    VariableExtractionError,
    extract_variables,
    substitute_body,
    substitute_headers,
    substitute_path,
    substitute_string,
)


class TestVariableSubstitution(unittest.TestCase):
    """Tests for {{var}} substitution across paths, headers, and bodies."""

    def test_simple_and_multiple_placeholders(self) -> None:
        variables = {"user_id": 42, "org": "acme", "active": True, "ratio": 0.5}
        self.assertEqual(substitute_string("/users/{{user_id}}", variables), "/users/42")
        self.assertEqual(
            substitute_string("/orgs/{{org}}/users/{{user_id}}?active={{active}}&r={{ratio}}", variables),
            "/orgs/acme/users/42?active=true&r=0.5",
        )

    def test_path_and_header_substitution_immutability(self) -> None:
        headers = {"Authorization": "Bearer {{token}}", "X-User": "{{user_id}}"}
        original_headers = copy.deepcopy(headers)

        resolved_path = substitute_path("/items/{{item_id}}", {"item_id": "abc"})
        resolved_headers = substitute_headers(headers, {"token": "sec", "user_id": 7})

        self.assertEqual(resolved_path, "/items/abc")
        self.assertEqual(resolved_headers, {"Authorization": "Bearer sec", "X-User": "7"})
        self.assertEqual(headers, original_headers)

    def test_nested_body_substitution_preserves_types_and_immutability(self) -> None:
        body = {
            "id": "{{user_id}}",
            "count": 3,
            "enabled": False,
            "optional": None,
            "nested": {
                "tag": "prefix-{{tag}}",
                "items": ["{{first}}", 99, {"deep": "{{second}}"}],
            },
        }
        original_body = copy.deepcopy(body)
        variables = {"user_id": 10, "tag": "v1", "first": "a", "second": "b"}

        resolved = substitute_body(body, variables)

        self.assertEqual(
            resolved,
            {
                "id": "10",
                "count": 3,
                "enabled": False,
                "optional": None,
                "nested": {
                    "tag": "prefix-v1",
                    "items": ["a", 99, {"deep": "b"}],
                },
            },
        )
        self.assertEqual(body, original_body)

    def test_missing_variable_raises_error(self) -> None:
        with self.assertRaises(MissingVariableError):
            substitute_path("/users/{{missing_id}}", {})

    def test_unsupported_variable_values_rejected(self) -> None:
        for bad_value in (None, {"a": 1}, [1, 2]):
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(UnsupportedVariableValueError):
                    substitute_string("{{val}}", {"val": bad_value})


class TestVariableExtraction(unittest.TestCase):
    """Tests for JSON dot/index path and header variable extraction."""

    def test_json_dot_and_array_index_extraction(self) -> None:
        payload = {
            "data": {"id": 101, "profile": {"name": "Alice"}},
            "items": [{"id": "item-a"}, {"id": "item-b"}],
        }
        spec = {
            "user_id": "data.id",
            "user_name": "$.data.profile.name",
            "second_item": "items.1.id",
        }
        extracted = extract_variables(spec, payload)
        self.assertEqual(
            extracted,
            {"user_id": 101, "user_name": "Alice", "second_item": "item-b"},
        )

    def test_header_extraction_case_insensitive(self) -> None:
        headers = {"Content-Type": "application/json", "Location": "/orders/55"}
        extracted = extract_variables(
            {"order_url": "header:location", "ctype": "HEADER:content-type"},
            response_body=None,
            response_headers=headers,
        )
        self.assertEqual(
            extracted,
            {"order_url": "/orders/55", "ctype": "application/json"},
        )

    def test_missing_paths_and_headers_raise_error(self) -> None:
        payload = {"data": {"id": 1}, "items": ["only-one"]}
        for expr in (
            "data.missing",
            "items.5",
            "items.notanindex",
            "data.id.subkey",
            "header:X-Missing",
        ):
            with self.subTest(expr=expr):
                with self.assertRaises(VariableExtractionError):
                    extract_variables({"out": expr}, payload, {"Location": "/x"})

    def test_invalid_extraction_inputs_raise_error(self) -> None:
        for expr, body in (
            ("", {"a": 1}),
            ("$.", {"a": 1}),
            ("a..b", {"a": {"b": 1}}),
            ("data.id", None),
            ("data.id", "plain text"),
            ("header:", {"Location": "/x"}),
        ):
            with self.subTest(expr=expr, body=body):
                with self.assertRaises(VariableExtractionError):
                    extract_variables({"out": expr}, body, {"Location": "/x"})


if __name__ == "__main__":
    unittest.main()
