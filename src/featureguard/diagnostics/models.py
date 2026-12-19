"""Immutable data models and strict serialization for M11.2 FailureCase."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from featureguard.oracle.models import OracleVerdictKind

FAILURE_CASE_SCHEMA_VERSION = "1.0"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_EXPECTED_CASE_FIELDS = frozenset(
    {
        "failure_case_id",
        "schema_version",
        "run_workflow_id",
        "project_id",
        "candidate_config_name",
        "candidate_config_fingerprint",
        "spec_id",
        "spec_hashes",
        "binding_fingerprint",
        "approval_fingerprint",
        "failed_requirement_ids",
        "inconclusive_requirement_ids",
        "assertion_citations",
        "trace_sequence_ids",
        "trace_available",
        "missing_artifacts",
        "captured_at",
        "case_sha256",
    }
)
_EXPECTED_CITATION_FIELDS = frozenset(
    {
        "assertion_id",
        "requirement_id",
        "claim_ref",
        "verdict",
        "sequence_id",
        "step_id",
        "status_code",
        "aborted",
        "detail",
        "error",
        "redacted",
    }
)


def _require_non_empty_str(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value


def _require_optional_sha256(name: str, value: Any) -> None:
    if value is None:
        return
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise ValueError(f"{name} must be a 64-character lowercase hex SHA-256 string or None.")


def _require_unique_str_tuple(name: str, value: Any) -> None:
    if not isinstance(value, tuple):
        raise ValueError(f"{name} must be a tuple of strings.")
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{name} entries must be non-empty strings.")
        if item in seen:
            raise ValueError(f"{name} contains duplicate entry {item!r}.")
        seen.add(item)


def _validate_iso_timestamp(value: Any) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("captured_at must be a non-empty ISO-8601 timestamp string.")
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"captured_at is not a valid ISO-8601 timestamp: {value!r}") from exc


@dataclass(frozen=True)
class SanitizedAssertionCitation:
    """Redacted, immutable citation linking a failed/inconclusive M4 assertion."""

    assertion_id: str
    requirement_id: str
    claim_ref: str
    verdict: OracleVerdictKind
    sequence_id: str | None = None
    step_id: str | None = None
    status_code: int | None = None
    aborted: bool = False
    detail: str = ""
    error: str | None = None
    redacted: bool = False

    def __post_init__(self) -> None:
        _require_non_empty_str("assertion_id", self.assertion_id)
        _require_non_empty_str("requirement_id", self.requirement_id)
        _require_non_empty_str("claim_ref", self.claim_ref)
        if not isinstance(self.verdict, OracleVerdictKind):
            raise ValueError("verdict must be an OracleVerdictKind.")
        if self.sequence_id is not None:
            _require_non_empty_str("sequence_id", self.sequence_id)
        if self.step_id is not None:
            _require_non_empty_str("step_id", self.step_id)
        if self.status_code is not None and (
            isinstance(self.status_code, bool) or not isinstance(self.status_code, int)
        ):
            raise ValueError("status_code must be an integer or None.")
        if not isinstance(self.aborted, bool):
            raise ValueError("aborted must be a boolean.")
        if not isinstance(self.detail, str):
            raise ValueError("detail must be a string.")
        if self.error is not None and not isinstance(self.error, str):
            raise ValueError("error must be a string or None.")
        if not isinstance(self.redacted, bool):
            raise ValueError("redacted must be a boolean.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "assertion_id": self.assertion_id,
            "requirement_id": self.requirement_id,
            "claim_ref": self.claim_ref,
            "verdict": self.verdict.value,
            "sequence_id": self.sequence_id,
            "step_id": self.step_id,
            "status_code": self.status_code,
            "aborted": self.aborted,
            "detail": self.detail,
            "error": self.error,
            "redacted": self.redacted,
        }


def compute_failure_case_sha256(
    *,
    schema_version: str,
    run_workflow_id: str,
    project_id: str,
    candidate_config_name: str | None,
    candidate_config_fingerprint: str | None,
    spec_id: str | None,
    spec_hashes: tuple[str, str] | None,
    binding_fingerprint: str | None,
    approval_fingerprint: str | None,
    failed_requirement_ids: tuple[str, ...],
    inconclusive_requirement_ids: tuple[str, ...],
    assertion_citations: tuple[SanitizedAssertionCitation, ...],
    trace_sequence_ids: tuple[str, ...],
    trace_available: bool,
    missing_artifacts: tuple[str, ...],
) -> str:
    """Compute canonical SHA-256 over logical FailureCase evidence.

    Excludes ``captured_at``, ``failure_case_id``, and ``case_sha256`` so
    repeated captures of identical source evidence yield the exact same digest.
    """
    payload = {
        "schema_version": schema_version,
        "run_workflow_id": run_workflow_id,
        "project_id": project_id,
        "candidate_config_name": candidate_config_name,
        "candidate_config_fingerprint": candidate_config_fingerprint,
        "spec_id": spec_id,
        "spec_hashes": list(spec_hashes) if spec_hashes is not None else None,
        "binding_fingerprint": binding_fingerprint,
        "approval_fingerprint": approval_fingerprint,
        "failed_requirement_ids": list(failed_requirement_ids),
        "inconclusive_requirement_ids": list(inconclusive_requirement_ids),
        "assertion_citations": [c.to_dict() for c in assertion_citations],
        "trace_sequence_ids": list(trace_sequence_ids),
        "trace_available": trace_available,
        "missing_artifacts": list(missing_artifacts),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class FailureCase:
    """Immutable, secret-safe capture of M4 failed/inconclusive verification evidence."""

    failure_case_id: str
    schema_version: str
    run_workflow_id: str
    project_id: str
    candidate_config_name: str | None
    candidate_config_fingerprint: str | None
    spec_id: str | None
    spec_hashes: tuple[str, str] | None
    binding_fingerprint: str | None
    approval_fingerprint: str | None
    failed_requirement_ids: tuple[str, ...]
    inconclusive_requirement_ids: tuple[str, ...]
    assertion_citations: tuple[SanitizedAssertionCitation, ...]
    trace_sequence_ids: tuple[str, ...]
    trace_available: bool
    missing_artifacts: tuple[str, ...]
    captured_at: str
    case_sha256: str

    def __post_init__(self) -> None:
        _require_non_empty_str("failure_case_id", self.failure_case_id)
        if self.schema_version != FAILURE_CASE_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported FailureCase schema_version {self.schema_version!r}; "
                f"expected {FAILURE_CASE_SCHEMA_VERSION!r}."
            )
        _require_non_empty_str("run_workflow_id", self.run_workflow_id)
        _require_non_empty_str("project_id", self.project_id)
        if self.candidate_config_name is not None:
            _require_non_empty_str("candidate_config_name", self.candidate_config_name)
        _require_optional_sha256("candidate_config_fingerprint", self.candidate_config_fingerprint)
        if self.spec_id is not None:
            _require_non_empty_str("spec_id", self.spec_id)
        if self.spec_hashes is not None:
            if not isinstance(self.spec_hashes, tuple) or len(self.spec_hashes) != 2:
                raise ValueError("spec_hashes must be a 2-tuple of SHA-256 strings or None.")
            _require_optional_sha256("spec_hashes[0]", self.spec_hashes[0])
            _require_optional_sha256("spec_hashes[1]", self.spec_hashes[1])
        _require_optional_sha256("binding_fingerprint", self.binding_fingerprint)
        _require_optional_sha256("approval_fingerprint", self.approval_fingerprint)
        _require_unique_str_tuple("failed_requirement_ids", self.failed_requirement_ids)
        _require_unique_str_tuple("inconclusive_requirement_ids", self.inconclusive_requirement_ids)
        if set(self.failed_requirement_ids) & set(self.inconclusive_requirement_ids):
            raise ValueError(
                "A requirement_id cannot appear in both failed_requirement_ids and inconclusive_requirement_ids."
            )
        if not isinstance(self.assertion_citations, tuple):
            raise ValueError("assertion_citations must be a tuple of SanitizedAssertionCitation.")
        for cit in self.assertion_citations:
            if not isinstance(cit, SanitizedAssertionCitation):
                raise ValueError("assertion_citations entries must be SanitizedAssertionCitation.")
        _require_unique_str_tuple("trace_sequence_ids", self.trace_sequence_ids)
        if not isinstance(self.trace_available, bool):
            raise ValueError("trace_available must be a boolean.")
        _require_unique_str_tuple("missing_artifacts", self.missing_artifacts)
        if not self.trace_available and "execution_trace" not in self.missing_artifacts:
            raise ValueError("missing_artifacts must include 'execution_trace' when trace_available is False.")
        if self.trace_available and "execution_trace" in self.missing_artifacts:
            raise ValueError("missing_artifacts cannot include 'execution_trace' when trace_available is True.")
        _validate_iso_timestamp(self.captured_at)
        if not isinstance(self.case_sha256, str) or not _SHA256_RE.match(self.case_sha256):
            raise ValueError("case_sha256 must be a 64-character lowercase hex SHA-256 string.")

        expected_sha = compute_failure_case_sha256(
            schema_version=self.schema_version,
            run_workflow_id=self.run_workflow_id,
            project_id=self.project_id,
            candidate_config_name=self.candidate_config_name,
            candidate_config_fingerprint=self.candidate_config_fingerprint,
            spec_id=self.spec_id,
            spec_hashes=self.spec_hashes,
            binding_fingerprint=self.binding_fingerprint,
            approval_fingerprint=self.approval_fingerprint,
            failed_requirement_ids=self.failed_requirement_ids,
            inconclusive_requirement_ids=self.inconclusive_requirement_ids,
            assertion_citations=self.assertion_citations,
            trace_sequence_ids=self.trace_sequence_ids,
            trace_available=self.trace_available,
            missing_artifacts=self.missing_artifacts,
        )
        if self.case_sha256 != expected_sha:
            raise ValueError(
                f"case_sha256 integrity mismatch: expected {expected_sha}, got {self.case_sha256}."
            )


def serialize_failure_case(case: FailureCase) -> dict[str, Any]:
    """Serialize a ``FailureCase`` into a versioned JSON-compatible dictionary."""
    if not isinstance(case, FailureCase):
        raise ValueError("case must be a FailureCase instance.")
    return {
        "failure_case_id": case.failure_case_id,
        "schema_version": case.schema_version,
        "run_workflow_id": case.run_workflow_id,
        "project_id": case.project_id,
        "candidate_config_name": case.candidate_config_name,
        "candidate_config_fingerprint": case.candidate_config_fingerprint,
        "spec_id": case.spec_id,
        "spec_hashes": list(case.spec_hashes) if case.spec_hashes is not None else None,
        "binding_fingerprint": case.binding_fingerprint,
        "approval_fingerprint": case.approval_fingerprint,
        "failed_requirement_ids": list(case.failed_requirement_ids),
        "inconclusive_requirement_ids": list(case.inconclusive_requirement_ids),
        "assertion_citations": [c.to_dict() for c in case.assertion_citations],
        "trace_sequence_ids": list(case.trace_sequence_ids),
        "trace_available": case.trace_available,
        "missing_artifacts": list(case.missing_artifacts),
        "captured_at": case.captured_at,
        "case_sha256": case.case_sha256,
    }


def deserialize_failure_case(payload: Mapping[str, Any]) -> FailureCase:
    """Strictly deserialize and validate a ``FailureCase`` JSON payload."""
    if not isinstance(payload, Mapping):
        raise ValueError("FailureCase payload must be a JSON object.")
    keys = set(payload.keys())
    unknown = keys - _EXPECTED_CASE_FIELDS
    if unknown:
        raise ValueError(f"Unknown FailureCase field(s): {sorted(unknown)}.")
    missing = _EXPECTED_CASE_FIELDS - keys
    if missing:
        raise ValueError(f"Missing FailureCase field(s): {sorted(missing)}.")

    raw_hashes = payload["spec_hashes"]
    spec_hashes: tuple[str, str] | None
    if raw_hashes is None:
        spec_hashes = None
    elif isinstance(raw_hashes, list) and len(raw_hashes) == 2:
        spec_hashes = (raw_hashes[0], raw_hashes[1])
    else:
        raise ValueError("spec_hashes must be a 2-element list or null.")

    raw_citations = payload["assertion_citations"]
    if not isinstance(raw_citations, list):
        raise ValueError("assertion_citations must be a list.")
    citations: list[SanitizedAssertionCitation] = []
    for entry in raw_citations:
        if not isinstance(entry, Mapping):
            raise ValueError("assertion_citations entries must be objects.")
        c_keys = set(entry.keys())
        c_unknown = c_keys - _EXPECTED_CITATION_FIELDS
        if c_unknown:
            raise ValueError(f"Unknown SanitizedAssertionCitation field(s): {sorted(c_unknown)}.")
        c_missing = _EXPECTED_CITATION_FIELDS - c_keys
        if c_missing:
            raise ValueError(f"Missing SanitizedAssertionCitation field(s): {sorted(c_missing)}.")
        verdict = OracleVerdictKind(entry["verdict"])
        citations.append(
            SanitizedAssertionCitation(
                assertion_id=entry["assertion_id"],
                requirement_id=entry["requirement_id"],
                claim_ref=entry["claim_ref"],
                verdict=verdict,
                sequence_id=entry["sequence_id"],
                step_id=entry["step_id"],
                status_code=entry["status_code"],
                aborted=entry["aborted"],
                detail=entry["detail"],
                error=entry["error"],
                redacted=entry["redacted"],
            )
        )

    def _as_str_tuple(name: str, val: Any) -> tuple[str, ...]:
        if not isinstance(val, list):
            raise ValueError(f"{name} must be a list of strings.")
        return tuple(val)

    return FailureCase(
        failure_case_id=payload["failure_case_id"],
        schema_version=payload["schema_version"],
        run_workflow_id=payload["run_workflow_id"],
        project_id=payload["project_id"],
        candidate_config_name=payload["candidate_config_name"],
        candidate_config_fingerprint=payload["candidate_config_fingerprint"],
        spec_id=payload["spec_id"],
        spec_hashes=spec_hashes,
        binding_fingerprint=payload["binding_fingerprint"],
        approval_fingerprint=payload["approval_fingerprint"],
        failed_requirement_ids=_as_str_tuple("failed_requirement_ids", payload["failed_requirement_ids"]),
        inconclusive_requirement_ids=_as_str_tuple(
            "inconclusive_requirement_ids", payload["inconclusive_requirement_ids"]
        ),
        assertion_citations=tuple(citations),
        trace_sequence_ids=_as_str_tuple("trace_sequence_ids", payload["trace_sequence_ids"]),
        trace_available=payload["trace_available"],
        missing_artifacts=_as_str_tuple("missing_artifacts", payload["missing_artifacts"]),
        captured_at=payload["captured_at"],
        case_sha256=payload["case_sha256"],
    )
