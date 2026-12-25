"""Unit tests for M20.3 OpenAPI contract models, limits, and serialization."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import unittest

from featureguard.contracts import (
    CONTRACT_SCHEMA_VERSION,
    ContractIssue,
    ContractIssueSeverity,
    ContractLimits,
    ContractOperation,
    ContractParameter,
    ContractResponse,
    ContractSecurityScheme,
    DraftProvenance,
    NormalizedSchema,
    OpenAPIContract,
    ParameterLocation,
    SecuritySchemeType,
    compute_operation_id,
    deserialize_contract,
    loads_contract_json,
    serialize_contract,
)


def _sample_contract() -> OpenAPIContract:
    student = NormalizedSchema(
        json_types=("object",),
        required=("name",),
        properties=(
            ("age", NormalizedSchema(json_types=("integer",), minimum=0, maximum=150)),
            ("name", NormalizedSchema(json_types=("string",), min_length=1)),
            ("nickname", NormalizedSchema(json_types=("string",), nullable=True)),
        ),
    )
    op = ContractOperation(
        operation_id=compute_operation_id("post", "/students"),
        method="POST",
        path="/students",
        summary="Create student",
        tags=("students",),
        parameters=(ContractParameter("dry_run", ParameterLocation.QUERY, required=False),),
        request_content_type="application/json",
        request_schema=student,
        responses=(ContractResponse("201", "application/json", student),),
        security_schemes=("bearerAuth",),
    )
    return OpenAPIContract(
        schema_version=CONTRACT_SCHEMA_VERSION,
        contract_id="ctr-students",
        openapi_version="3.1.0",
        title="Student API",
        version="1.0.0",
        source_format="json",
        operations=(op,),
        schemas=(("Student", student),),
        security_schemes=(ContractSecurityScheme("bearerAuth", SecuritySchemeType.HTTP, http_scheme="bearer"),),
        issues=(ContractIssue("CIRCULAR_REF", ContractIssueSeverity.WARNING, "#/components/schemas/Node", "Cycle bounded."),),
    )


class TestContractModels(unittest.TestCase):
    def test_round_trip_determinism_immutability_and_provenance(self) -> None:
        c = _sample_contract()
        d1 = serialize_contract(c)
        d2 = serialize_contract(c)
        self.assertEqual(d1, d2)
        loaded = deserialize_contract(d1)
        self.assertEqual(loaded, c)
        self.assertEqual(loaded.content_sha256(), c.content_sha256())
        with self.assertRaises(FrozenInstanceError):
            c.title = "Mutated"  # type: ignore[misc]
        prov = DraftProvenance("ctr-students", c.content_sha256(), c.operations[0].operation_id, "#/paths/~1students/post")
        self.assertEqual(prov.to_dict()["generator_version"], CONTRACT_SCHEMA_VERSION)

    def test_validation_limits_digest_unknown_fields_and_duplicate_keys(self) -> None:
        c = _sample_contract()
        raw = serialize_contract(c)

        with self.assertRaises(ValueError):
            ContractLimits(max_operations=0)
        with self.assertRaises(ValueError):
            ContractLimits(max_yaml_aliases=9999)
        with self.assertRaises(ValueError):
            NormalizedSchema(json_types=("datetime",))
        with self.assertRaises(ValueError):
            NormalizedSchema(minimum=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ContractOperation("op-1", "TRACE", "/x")
        with self.assertRaises(ValueError):
            deserialize_contract({**raw, "schema_version": "2.0"})
        with self.assertRaises(ValueError):
            deserialize_contract({**raw, "extra": 1})
        with self.assertRaises(ValueError):
            deserialize_contract({**raw, "title": "Tampered"})
        with self.assertRaises(ValueError):
            loads_contract_json('{"schema_version":"1.0","schema_version":"1.0"}')
        with self.assertRaises(ValueError):
            serialize_contract(c, limits=ContractLimits(max_document_bytes=32))


if __name__ == "__main__":
    unittest.main()
