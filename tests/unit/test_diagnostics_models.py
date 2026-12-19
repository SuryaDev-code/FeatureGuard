"""Unit tests for M11.2 FailureCase models and strict serialization."""

from __future__ import annotations

import pytest

from featureguard.diagnostics import (
    FAILURE_CASE_SCHEMA_VERSION,
    FailureCase,
    SanitizedAssertionCitation,
    compute_failure_case_sha256,
    deserialize_failure_case,
    serialize_failure_case,
)
from featureguard.oracle.models import OracleVerdictKind

_SHA_A = "a" * 64
_SHA_B = "b" * 64


def _build_case(**overrides: object) -> FailureCase:
    cit = SanitizedAssertionCitation(
        assertion_id="A-1",
        requirement_id="REQ-001",
        claim_ref="REQ-001.action",
        verdict=OracleVerdictKind.FAIL,
        sequence_id="SEQ-1",
        step_id="STEP-1",
        status_code=500,
        detail="Expected 204 got 500",
    )
    kwargs: dict[str, object] = {
        "schema_version": FAILURE_CASE_SCHEMA_VERSION,
        "run_workflow_id": "wf-1",
        "project_id": "proj-1",
        "candidate_config_name": "cand-a",
        "candidate_config_fingerprint": _SHA_A,
        "spec_id": "SPEC-1",
        "spec_hashes": (_SHA_A, _SHA_B),
        "binding_fingerprint": None,
        "approval_fingerprint": _SHA_B,
        "failed_requirement_ids": ("REQ-001",),
        "inconclusive_requirement_ids": (),
        "assertion_citations": (cit,),
        "trace_sequence_ids": ("SEQ-1",),
        "trace_available": False,
        "missing_artifacts": ("binding_fingerprint", "execution_trace"),
    }
    kwargs.update(overrides)
    digest = compute_failure_case_sha256(
        schema_version=kwargs["schema_version"],  # type: ignore[arg-type]
        run_workflow_id=kwargs["run_workflow_id"],  # type: ignore[arg-type]
        project_id=kwargs["project_id"],  # type: ignore[arg-type]
        candidate_config_name=kwargs["candidate_config_name"],  # type: ignore[arg-type]
        candidate_config_fingerprint=kwargs["candidate_config_fingerprint"],  # type: ignore[arg-type]
        spec_id=kwargs["spec_id"],  # type: ignore[arg-type]
        spec_hashes=kwargs["spec_hashes"],  # type: ignore[arg-type]
        binding_fingerprint=kwargs["binding_fingerprint"],  # type: ignore[arg-type]
        approval_fingerprint=kwargs["approval_fingerprint"],  # type: ignore[arg-type]
        failed_requirement_ids=kwargs["failed_requirement_ids"],  # type: ignore[arg-type]
        inconclusive_requirement_ids=kwargs["inconclusive_requirement_ids"],  # type: ignore[arg-type]
        assertion_citations=kwargs["assertion_citations"],  # type: ignore[arg-type]
        trace_sequence_ids=kwargs["trace_sequence_ids"],  # type: ignore[arg-type]
        trace_available=kwargs["trace_available"],  # type: ignore[arg-type]
        missing_artifacts=kwargs["missing_artifacts"],  # type: ignore[arg-type]
    )
    return FailureCase(
        failure_case_id=f"fc-wf-1-{digest[:12]}",
        captured_at="2026-12-19T10:00:00+00:00",
        case_sha256=digest,
        **kwargs,  # type: ignore[arg-type]
    )


class TestFailureCaseModel:
    def test_roundtrip_and_timestamp_excluded_from_sha(self) -> None:
        c1 = _build_case()
        data = serialize_failure_case(c1)
        c2 = deserialize_failure_case(data)
        assert c2 == c1

        data_later = dict(data)
        data_later["captured_at"] = "2026-12-20T12:34:56+00:00"
        c3 = deserialize_failure_case(data_later)
        assert c3.case_sha256 == c1.case_sha256

    def test_immutability_and_validation(self) -> None:
        c = _build_case()
        with pytest.raises(AttributeError):
            c.project_id = "other"  # type: ignore[misc]

        with pytest.raises(ValueError, match="schema_version"):
            _build_case(schema_version="9.9")

        with pytest.raises(ValueError, match="SHA-256"):
            _build_case(candidate_config_fingerprint="not-a-sha")

        with pytest.raises(ValueError, match="duplicate"):
            _build_case(failed_requirement_ids=("REQ-001", "REQ-001"))

        with pytest.raises(ValueError, match="both failed_requirement_ids"):
            _build_case(
                failed_requirement_ids=("REQ-001",),
                inconclusive_requirement_ids=("REQ-001",),
            )

        with pytest.raises(ValueError, match="execution_trace"):
            _build_case(trace_available=False, missing_artifacts=("binding_fingerprint",))

    def test_deserialize_rejects_unknown_fields_and_tampered_sha(self) -> None:
        payload = serialize_failure_case(_build_case())

        extra = dict(payload)
        extra["injected"] = "evil"
        with pytest.raises(ValueError, match="Unknown"):
            deserialize_failure_case(extra)

        tampered = dict(payload)
        tampered["project_id"] = "tampered-proj"
        with pytest.raises(ValueError, match="mismatch"):
            deserialize_failure_case(tampered)
