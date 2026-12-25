"""Immutable contract draft review records and fail-closed validation (M20.7A).

Reviewer identity is attribution metadata, not cryptographic authentication.
Unresolved decisions are NEVER accepted as approvals. All generated drafts
remain advisory until explicit per-draft human approval is recorded.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import hashlib
import json
import re
from typing import Any

CONTRACT_REVIEW_SCHEMA_VERSION = "1.0"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_DRAFT_KINDS = frozenset({"payload", "assertion"})

_REVIEW_KEYS = frozenset(
    {
        "schema_version",
        "review_id",
        "contract_id",
        "contract_sha256",
        "draft_set_name",
        "draft_set_sha256",
        "reviewer_id",
        "reviewed_at",
        "decisions",
        "content_sha256",
    }
)
_DECISION_KEYS = frozenset({"draft_id", "draft_kind", "decision", "note"})


class ReviewDecisionKind(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"


def _req_non_empty(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value.strip()


def _req_sha256(name: str, value: object) -> str:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise ValueError(f"{name} must be a 64-character lowercase hex SHA-256.")
    return value


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_draft_set_sha256(draft_set_payload: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a serialized ``DraftSynthesisResult``."""
    if not isinstance(draft_set_payload, Mapping):
        raise ValueError("draft_set_payload must be a mapping.")
    return _canonical_sha256(draft_set_payload)


def collect_draft_inventory(
    draft_set_payload: Mapping[str, Any],
    *,
    expected_contract_id: str | None = None,
    expected_contract_sha256: str | None = None,
) -> tuple[tuple[str, str], ...]:
    """Return sorted unique ``(draft_id, draft_kind)`` pairs and verify provenance binding."""
    if not isinstance(draft_set_payload, Mapping):
        raise ValueError("draft_set_payload must be a mapping.")
    ds_contract_id = _req_non_empty("draft_set.contract_id", draft_set_payload.get("contract_id"))
    ds_contract_sha = _req_sha256(
        "draft_set.contract_sha256", draft_set_payload.get("contract_sha256")
    )
    if expected_contract_id is not None and ds_contract_id != expected_contract_id:
        raise ValueError(
            f"Draft set contract_id ({ds_contract_id!r}) does not match contract ({expected_contract_id!r})."
        )
    if expected_contract_sha256 is not None and ds_contract_sha != expected_contract_sha256:
        raise ValueError("Draft set contract_sha256 does not match current persisted contract.")

    seen: set[str] = set()
    inventory: list[tuple[str, str]] = []
    for section, kind in (("payload_drafts", "payload"), ("assertion_drafts", "assertion")):
        raw_list = draft_set_payload.get(section, ())
        if not isinstance(raw_list, Sequence) or isinstance(raw_list, (str, bytes)):
            raise ValueError(f"draft_set.{section} must be a sequence.")
        for entry in raw_list:
            if not isinstance(entry, Mapping):
                raise ValueError(f"Entry in draft_set.{section} must be a mapping.")
            did = _req_non_empty(f"{section}.draft_id", entry.get("draft_id"))
            if did in seen:
                raise ValueError(f"Duplicate draft_id {did!r} detected in draft set.")
            seen.add(did)
            prov = entry.get("provenance")
            if not isinstance(prov, Mapping):
                raise ValueError(f"Draft {did!r} is missing provenance mapping.")
            p_cid = _req_non_empty(f"{did}.provenance.contract_id", prov.get("contract_id"))
            p_sha = _req_sha256(f"{did}.provenance.contract_sha256", prov.get("contract_sha256"))
            if p_cid != ds_contract_id or p_sha != ds_contract_sha:
                raise ValueError(
                    f"Draft {did!r} provenance does not match draft set contract identity/digest."
                )
            inventory.append((did, kind))

    inventory.sort(key=lambda item: item[0])
    return tuple(inventory)


@dataclass(frozen=True)
class DraftReviewDecision:
    """Explicit human decision for a single generated contract draft."""

    draft_id: str
    draft_kind: str
    decision: ReviewDecisionKind
    note: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "draft_id", _req_non_empty("draft_id", self.draft_id))
        if self.draft_kind not in _VALID_DRAFT_KINDS:
            raise ValueError(f"draft_kind must be one of {sorted(_VALID_DRAFT_KINDS)}.")
        if not isinstance(self.decision, ReviewDecisionKind):
            raise ValueError("decision must be a ReviewDecisionKind ('approve' or 'reject').")
        if not isinstance(self.note, str):
            raise ValueError("note must be a string.")
        object.__setattr__(self, "note", self.note.strip())

    def to_dict(self) -> dict[str, Any]:
        return {
            "draft_id": self.draft_id,
            "draft_kind": self.draft_kind,
            "decision": self.decision.value,
            "note": self.note,
        }


@dataclass(frozen=True)
class ContractDraftReviewRecord:
    """Immutable human review record bound to exact contract and draft-set digests."""

    review_id: str
    contract_id: str
    contract_sha256: str
    draft_set_name: str
    draft_set_sha256: str
    reviewer_id: str
    reviewed_at: datetime
    decisions: tuple[DraftReviewDecision, ...]
    schema_version: str = CONTRACT_REVIEW_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONTRACT_REVIEW_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported contract review schema_version {self.schema_version!r}."
            )
        object.__setattr__(self, "review_id", _req_non_empty("review_id", self.review_id))
        object.__setattr__(self, "contract_id", _req_non_empty("contract_id", self.contract_id))
        object.__setattr__(
            self, "contract_sha256", _req_sha256("contract_sha256", self.contract_sha256)
        )
        object.__setattr__(
            self, "draft_set_name", _req_non_empty("draft_set_name", self.draft_set_name)
        )
        object.__setattr__(
            self, "draft_set_sha256", _req_sha256("draft_set_sha256", self.draft_set_sha256)
        )
        object.__setattr__(self, "reviewer_id", _req_non_empty("reviewer_id", self.reviewer_id))
        if not isinstance(self.reviewed_at, datetime) or self.reviewed_at.tzinfo is None:
            raise ValueError("reviewed_at must be a timezone-aware datetime.")
        if not isinstance(self.decisions, tuple):
            raise ValueError("decisions must be a tuple of DraftReviewDecision.")
        seen: set[str] = set()
        for dec in self.decisions:
            if not isinstance(dec, DraftReviewDecision):
                raise ValueError("decisions entries must be DraftReviewDecision instances.")
            if dec.draft_id in seen:
                raise ValueError(f"Duplicate decision for draft_id {dec.draft_id!r}.")
            seen.add(dec.draft_id)

    def approved_draft_ids(self) -> tuple[str, ...]:
        return tuple(d.draft_id for d in self.decisions if d.decision is ReviewDecisionKind.APPROVE)

    def rejected_draft_ids(self) -> tuple[str, ...]:
        return tuple(d.draft_id for d in self.decisions if d.decision is ReviewDecisionKind.REJECT)

    def _canonical_body(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "review_id": self.review_id,
            "contract_id": self.contract_id,
            "contract_sha256": self.contract_sha256,
            "draft_set_name": self.draft_set_name,
            "draft_set_sha256": self.draft_set_sha256,
            "reviewer_id": self.reviewer_id,
            "reviewed_at": self.reviewed_at.astimezone(timezone.utc).isoformat(),
            "decisions": [d.to_dict() for d in sorted(self.decisions, key=lambda x: x.draft_id)],
        }

    def content_sha256(self) -> str:
        return _canonical_sha256(self._canonical_body())

    def to_dict(self) -> dict[str, Any]:
        body = self._canonical_body()
        body["content_sha256"] = self.content_sha256()
        return body


def export_review_template(
    draft_set_name: str,
    draft_set_payload: Mapping[str, Any],
) -> dict[str, Any]:
    """Export an unapproved review template with every draft marked ``unresolved``."""
    clean_name = _req_non_empty("draft_set_name", draft_set_name)
    inventory = collect_draft_inventory(draft_set_payload)
    return {
        "schema_version": CONTRACT_REVIEW_SCHEMA_VERSION,
        "contract_id": draft_set_payload["contract_id"],
        "contract_sha256": draft_set_payload["contract_sha256"],
        "draft_set_name": clean_name,
        "draft_set_sha256": compute_draft_set_sha256(draft_set_payload),
        "reviewer_id": "",
        "attribution_notice": (
            "reviewer_id is attribution metadata, not cryptographic authentication. "
            "Replace every 'unresolved' decision with explicit 'approve' or 'reject'."
        ),
        "decisions": [
            {
                "draft_id": did,
                "draft_kind": kind,
                "decision": "unresolved",
                "note": "",
            }
            for did, kind in inventory
        ],
    }


def validate_review_decisions(
    draft_set_name: str,
    draft_set_payload: Mapping[str, Any],
    *,
    contract_id: str,
    contract_sha256: str,
    reviewer_id: str,
    decisions: Sequence[Mapping[str, Any]],
    reviewed_at: datetime | None = None,
) -> ContractDraftReviewRecord:
    """Validate explicit human per-draft decisions and produce an immutable review record."""
    clean_name = _req_non_empty("draft_set_name", draft_set_name)
    clean_contract_id = _req_non_empty("contract_id", contract_id)
    clean_contract_sha = _req_sha256("contract_sha256", contract_sha256)
    clean_reviewer = _req_non_empty("reviewer_id", reviewer_id)

    inventory = collect_draft_inventory(
        draft_set_payload,
        expected_contract_id=clean_contract_id,
        expected_contract_sha256=clean_contract_sha,
    )
    expected_map = dict(inventory)
    draft_set_sha = compute_draft_set_sha256(draft_set_payload)

    if not isinstance(decisions, Sequence) or isinstance(decisions, (str, bytes)):
        raise ValueError("decisions must be a sequence of decision objects.")

    parsed: dict[str, DraftReviewDecision] = {}
    for entry in decisions:
        if not isinstance(entry, Mapping):
            raise ValueError("Each review decision entry must be a mapping.")
        did = _req_non_empty("decision.draft_id", entry.get("draft_id"))
        if did in parsed:
            raise ValueError(f"Duplicate review decision for draft_id {did!r}.")
        if did not in expected_map:
            raise ValueError(f"Unknown draft_id {did!r} not present in draft set {clean_name!r}.")
        raw_dec = entry.get("decision")
        if not isinstance(raw_dec, str) or raw_dec.strip().lower() not in {"approve", "reject"}:
            raise ValueError(
                f"Decision for draft_id {did!r} must explicitly be 'approve' or 'reject' "
                f"(got {raw_dec!r}; unresolved decisions are never accepted)."
            )
        note = entry.get("note", "")
        if not isinstance(note, str):
            raise ValueError(f"note for draft_id {did!r} must be a string.")
        parsed[did] = DraftReviewDecision(
            draft_id=did,
            draft_kind=expected_map[did],
            decision=ReviewDecisionKind(raw_dec.strip().lower()),
            note=note,
        )

    missing = sorted(set(expected_map.keys()) - set(parsed.keys()))
    if missing:
        raise ValueError(f"Missing explicit review decision(s) for draft_id(s): {missing}.")

    ordered = tuple(parsed[did] for did in sorted(parsed.keys()))
    ts = (reviewed_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    rid_seed = f"{clean_contract_sha}|{draft_set_sha}|{clean_reviewer}|{ts.isoformat()}"
    review_id = f"rev-{hashlib.sha256(rid_seed.encode('utf-8')).hexdigest()[:12]}"

    return ContractDraftReviewRecord(
        review_id=review_id,
        contract_id=clean_contract_id,
        contract_sha256=clean_contract_sha,
        draft_set_name=clean_name,
        draft_set_sha256=draft_set_sha,
        reviewer_id=clean_reviewer,
        reviewed_at=ts,
        decisions=ordered,
    )


def serialize_review_record(record: ContractDraftReviewRecord) -> dict[str, Any]:
    return record.to_dict()


def deserialize_review_record(payload: Mapping[str, Any]) -> ContractDraftReviewRecord:
    if not isinstance(payload, Mapping):
        raise ValueError("Review record payload must be a mapping.")
    unknown = set(payload.keys()) - _REVIEW_KEYS
    if unknown:
        raise ValueError(f"Unknown field(s) in review record: {sorted(unknown)}.")

    raw_decisions = payload.get("decisions")
    if not isinstance(raw_decisions, Sequence) or isinstance(raw_decisions, (str, bytes)):
        raise ValueError("Review record decisions must be a sequence.")

    decisions: list[DraftReviewDecision] = []
    for entry in raw_decisions:
        if not isinstance(entry, Mapping):
            raise ValueError("Review decision entry must be a mapping.")
        d_unknown = set(entry.keys()) - _DECISION_KEYS
        if d_unknown:
            raise ValueError(f"Unknown field(s) in review decision: {sorted(d_unknown)}.")
        raw_dec = entry.get("decision")
        if raw_dec not in {"approve", "reject"}:
            raise ValueError(f"Invalid stored review decision {raw_dec!r}.")
        decisions.append(
            DraftReviewDecision(
                draft_id=entry.get("draft_id", ""),
                draft_kind=entry.get("draft_kind", ""),
                decision=ReviewDecisionKind(raw_dec),
                note=entry.get("note", ""),
            )
        )

    raw_ts = _req_non_empty("reviewed_at", payload.get("reviewed_at"))
    try:
        dt = datetime.fromisoformat(raw_ts)
    except ValueError as exc:
        raise ValueError(f"Invalid reviewed_at ISO timestamp: {raw_ts!r}.") from exc
    if dt.tzinfo is None:
        raise ValueError("reviewed_at must include timezone offset.")

    record = ContractDraftReviewRecord(
        review_id=payload.get("review_id", ""),
        contract_id=payload.get("contract_id", ""),
        contract_sha256=payload.get("contract_sha256", ""),
        draft_set_name=payload.get("draft_set_name", ""),
        draft_set_sha256=payload.get("draft_set_sha256", ""),
        reviewer_id=payload.get("reviewer_id", ""),
        reviewed_at=dt,
        decisions=tuple(sorted(decisions, key=lambda x: x.draft_id)),
        schema_version=payload.get("schema_version", ""),
    )

    stored_sha = _req_sha256("content_sha256", payload.get("content_sha256"))
    if record.content_sha256() != stored_sha:
        raise ValueError("Review record content_sha256 mismatch (corrupted or tampered).")
    return record
