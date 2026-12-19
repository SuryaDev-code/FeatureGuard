"""Unit tests for FeatureGuard M18.2 coverage models, config, and serialization."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import unittest

from featureguard.coverage import (
    COVERAGE_SCHEMA_VERSION,
    AssertionStrength,
    ClaimCoverageEntry,
    CoverageDimension,
    CoverageEvidenceRef,
    CoverageGap,
    CoverageGapKind,
    CoverageLimits,
    CoverageMatrix,
    CoverageStatus,
    EvidenceLayer,
    EvidenceSufficiency,
    RequirementCoverageReport,
    ScenarioRedundancyFinding,
    SufficiencyThresholds,
    compute_coverage_id,
    deserialize_coverage_matrix,
    serialize_coverage_matrix,
)


def _sample_matrix() -> CoverageMatrix:
    ref = CoverageEvidenceRef(
        ref_id="ref-1",
        layer=EvidenceLayer.RUNTIME_OBSERVED,
        source_kind="m4_assertion",
        sequence_id="SEQ-1",
        step_id="step_1",
        assertion_id="AST-1",
    )
    claim = ClaimCoverageEntry(
        requirement_id="REQ-001",
        claim_ref="expected_outcomes[0]",
        status=CoverageStatus.COVERED,
        strongest_assertion=AssertionStrength.STRONG,
        evidence_layer=EvidenceLayer.RUNTIME_OBSERVED,
        assertion_ids=("AST-1",),
        evidence_refs=(ref,),
        reasons=("Verified with JSON_FIELD_EQUALS.",),
    )
    gap = CoverageGap(
        gap_id=compute_coverage_id("gap", "REQ-002", "expected_outcomes[0]"),
        kind=CoverageGapKind.STATIC_ONLY_PATH,
        dimension=CoverageDimension.STATIC_PATH,
        requirement_id="REQ-002",
        claim_ref="expected_outcomes[0]",
        description="Route exists statically but has no runtime trace.",
        evidence_layer=EvidenceLayer.STATIC_ADVISORY,
    )
    req = RequirementCoverageReport(
        requirement_id="REQ-001",
        m4_verdict="pass",
        m4_implementation_status="implemented",
        evidence_sufficiency=EvidenceSufficiency.SUFFICIENT,
        weak_assertion_count=0,
        moderate_assertion_count=0,
        strong_assertion_count=1,
        claims=(claim,),
        gaps=(),
        advisory_note="All authoritative claims exercised with strong evidence.",
    )
    red = ScenarioRedundancyFinding(
        scenario_id="SCN-DUP",
        marginal_gain=0,
        subsumed_by_scenario_ids=("SCN-MAIN",),
        reason="Covers exact same transition and assertions.",
    )
    return CoverageMatrix(
        coverage_id=compute_coverage_id("cov", "SPEC-1", "RUN-1"),
        schema_version=COVERAGE_SCHEMA_VERSION,
        spec_id="SPEC-1",
        run_id="RUN-1",
        requirements=(req,),
        gaps=(gap,),
        redundancies=(red,),
    )


class TestCoverageConfig(unittest.TestCase):
    def test_limits_and_thresholds_validation(self) -> None:
        limits = CoverageLimits()
        self.assertGreater(limits.max_claims, 0)
        with self.assertRaises(ValueError):
            CoverageLimits(max_claims=0)
        with self.assertRaises(ValueError):
            CoverageLimits(max_claims=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            CoverageLimits(max_json_bytes=999_999_999)

        thresholds = SufficiencyThresholds()
        self.assertEqual(thresholds.min_assertions_per_authoritative_claim, 1)
        with self.assertRaises(ValueError):
            SufficiencyThresholds(require_non_weak_for_mutations="yes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            SufficiencyThresholds(min_assertions_per_authoritative_claim=0)


class TestCoverageModelsAndSerialization(unittest.TestCase):
    def test_round_trip_determinism_and_immutability(self) -> None:
        m = _sample_matrix()
        raw1 = serialize_coverage_matrix(m)
        raw2 = serialize_coverage_matrix(m)
        self.assertEqual(raw1, raw2)
        loaded = deserialize_coverage_matrix(raw1)
        self.assertEqual(loaded, m)
        self.assertEqual(loaded.content_sha256(), m.content_sha256())

        with self.assertRaises(FrozenInstanceError):
            m.spec_id = "MUTATED"  # type: ignore[misc]

    def test_static_and_historical_evidence_cannot_count_as_runtime_coverage(self) -> None:
        with self.assertRaises(ValueError):
            ClaimCoverageEntry(
                requirement_id="REQ-1",
                claim_ref="c0",
                status=CoverageStatus.COVERED,
                strongest_assertion=AssertionStrength.STRONG,
                evidence_layer=EvidenceLayer.STATIC_ADVISORY,
            )
        with self.assertRaises(ValueError):
            ClaimCoverageEntry(
                requirement_id="REQ-1",
                claim_ref="c0",
                status=CoverageStatus.PARTIAL,
                strongest_assertion=AssertionStrength.MODERATE,
                evidence_layer=EvidenceLayer.HISTORICAL_HINT,
            )
        with self.assertRaises(ValueError):
            CoverageGap(
                gap_id="gap-1",
                kind=CoverageGapKind.UNEXERCISED_CLAIM,
                dimension=CoverageDimension.ATOMIC_CLAIM,
                requirement_id="REQ-1",
                claim_ref="c0",
                description="Hint without flag.",
                evidence_layer=EvidenceLayer.HISTORICAL_HINT,
                hypothesis_only=False,
            )
        with self.assertRaises(ValueError):
            RequirementCoverageReport(
                requirement_id="REQ-1",
                m4_verdict="pass",
                m4_implementation_status="implemented",
                evidence_sufficiency=EvidenceSufficiency.SUFFICIENT,
                weak_assertion_count=0,
                moderate_assertion_count=0,
                strong_assertion_count=0,
                claims=(),
            )

    def test_runtime_provenance_required(self) -> None:
        with self.assertRaises(ValueError):
            CoverageEvidenceRef(
                ref_id="ref-bad",
                layer=EvidenceLayer.RUNTIME_OBSERVED,
                source_kind="m4_assertion",
            )

    def test_unsupported_schema_invalid_enum_integrity_and_secret_rejection(self) -> None:
        m = _sample_matrix()
        raw = serialize_coverage_matrix(m)

        bad_ver = dict(raw)
        bad_ver["schema_version"] = "99.0"
        with self.assertRaises(ValueError):
            deserialize_coverage_matrix(bad_ver)

        bad_sha = dict(raw)
        bad_sha["spec_id"] = "TAMPERED"
        with self.assertRaises(ValueError):
            deserialize_coverage_matrix(bad_sha)

        bad_secret = dict(raw)
        bad_secret["response_body"] = "secret raw body"
        with self.assertRaises(ValueError):
            deserialize_coverage_matrix(bad_secret)

        bad_enum = dict(raw)
        bad_enum["requirements"] = [
            {**raw["requirements"][0], "evidence_sufficiency": "invented"}
        ]
        with self.assertRaises(ValueError):
            deserialize_coverage_matrix(bad_enum)

        tiny = CoverageLimits(max_json_bytes=32)
        with self.assertRaises(ValueError):
            serialize_coverage_matrix(m, limits=tiny)
        with self.assertRaises(ValueError):
            deserialize_coverage_matrix(raw, limits=tiny)

        with self.assertRaises(ValueError):
            deserialize_coverage_matrix("not-a-mapping")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
