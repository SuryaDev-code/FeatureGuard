"""Immutable approved contract draft import bundle (M20.8B).

An ``ApprovedContractImportBundle`` is a standalone intermediate artifact stored
under ``ArtifactCategory.ARTIFACTS``. It is NEVER automatically converted into
authoritative M3 requirements or executable M2 ActionBindings, and it NEVER
constitutes runtime verification evidence or an M4 verdict.

Security & Integrity Notes:
    - Only drafts explicitly approved in a fingerprint-valid
      ``ContractDraftReviewRecord`` may enter the bundle.
    - Reviewer and importer identifiers are attribution metadata, not
      cryptographic authentication.
    - Canonical ``content_sha256`` detects tampering, corruption, or drift.
    - Plaintext secret keys are rejected anywhere inside imported drafts.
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

from featureguard.contracts.review import (
    ContractDraftReviewRecord,
    collect_draft_inventory,
    compute_draft_set_sha256,
)

CONTRACT_IMPORT_SCHEMA_VERSION = "1.0"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "authorization",
        "password",
        "passwd",
        "access_token",
        "refresh_token",
        "api_key",
        "secret",
        "client_secret",
        "private_key",
        "cookie",
        "set-cookie",
    }
)

_BUNDLE_KEYS = frozenset(
    {
        "schema_version",
        "import_id",
        "imported_at",
        "importer_id",
        "reviewer_id",
        "contract_id",
        "contract_sha256",
        "draft_set_name",
        "draft_set_sha256",
        "review_id",
        "review_sha256",
        "source_operation_ids",
        "approved_draft_ids",
        "approved_payload_drafts",
        "approved_assertion_drafts",
        "binding_templates",
        "advisory_only",
        "auto_imported",
        "executable",
        "content_sha256",
    }
)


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


def _reject_plaintext_secrets(value: Any, *, path: str = "bundle") -> None:
    if isinstance(value, Mapping):
        for k, v in value.items():
            key_lower = str(k).strip().lower()
            if key_lower in _FORBIDDEN_SECRET_KEYS and v not in (None, "", "<REDACTED>"):
                # Allow structured SecretReference placeholders ({env: ...} / "${...}" / "secret_ref:...")
                if isinstance(v, str) and (
                    v.startswith("env:") or v.startswith("secret_ref:") or (v.startswith("${") and v.endswith("}"))
                ):
                    continue
                if isinstance(v, Mapping) and "env_var" in v:
                    continue
                raise ValueError(
                    f"Potential plaintext secret field {k!r} rejected at {path}."
                )
            _reject_plaintext_secrets(v, path=f"{path}.{k}")
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        for idx, item in enumerate(value):
            _reject_plaintext_secrets(item, path=f"{path}[{idx}]")


def _extract_operation_id(entry: Mapping[str, Any]) -> str | None:
    prov = entry.get("provenance")
    if isinstance(prov, Mapping):
        op_id = prov.get("operation_id")
        if isinstance(op_id, str) and op_id.strip():
            return op_id.strip()
    return None


@dataclass(frozen=True)
class ApprovedContractImportBundle:
    """Immutable intermediate bundle containing only explicitly approved drafts."""

    import_id: str
    imported_at: datetime
    importer_id: str
    reviewer_id: str
    contract_id: str
    contract_sha256: str
    draft_set_name: str
    draft_set_sha256: str
    review_id: str
    review_sha256: str
    source_operation_ids: tuple[str, ...]
    approved_draft_ids: tuple[str, ...]
    approved_payload_drafts: tuple[dict[str, Any], ...]
    approved_assertion_drafts: tuple[dict[str, Any], ...]
    binding_templates: tuple[dict[str, Any], ...] = ()
    advisory_only: bool = True
    auto_imported: bool = False
    executable: bool = False
    schema_version: str = CONTRACT_IMPORT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONTRACT_IMPORT_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported contract import schema_version {self.schema_version!r}."
            )
        object.__setattr__(self, "import_id", _req_non_empty("import_id", self.import_id))
        if not isinstance(self.imported_at, datetime) or self.imported_at.tzinfo is None:
            raise ValueError("imported_at must be a timezone-aware datetime.")
        object.__setattr__(self, "importer_id", _req_non_empty("importer_id", self.importer_id))
        object.__setattr__(self, "reviewer_id", _req_non_empty("reviewer_id", self.reviewer_id))
        object.__setattr__(self, "contract_id", _req_non_empty("contract_id", self.contract_id))
        object.__setattr__(self, "contract_sha256", _req_sha256("contract_sha256", self.contract_sha256))
        object.__setattr__(self, "draft_set_name", _req_non_empty("draft_set_name", self.draft_set_name))
        object.__setattr__(self, "draft_set_sha256", _req_sha256("draft_set_sha256", self.draft_set_sha256))
        object.__setattr__(self, "review_id", _req_non_empty("review_id", self.review_id))
        object.__setattr__(self, "review_sha256", _req_sha256("review_sha256", self.review_sha256))
        if self.advisory_only is not True:
            raise ValueError("ApprovedContractImportBundle must remain advisory_only=True.")
        if self.auto_imported is not False:
            raise ValueError("ApprovedContractImportBundle must remain auto_imported=False.")
        if self.executable is not False:
            raise ValueError("ApprovedContractImportBundle must remain executable=False.")
        _reject_plaintext_secrets(self.approved_payload_drafts, path="approved_payload_drafts")
        _reject_plaintext_secrets(self.approved_assertion_drafts, path="approved_assertion_drafts")
        _reject_plaintext_secrets(self.binding_templates, path="binding_templates")

    def _canonical_body(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "import_id": self.import_id,
            "imported_at": self.imported_at.astimezone(timezone.utc).isoformat(),
            "importer_id": self.importer_id,
            "reviewer_id": self.reviewer_id,
            "contract_id": self.contract_id,
            "contract_sha256": self.contract_sha256,
            "draft_set_name": self.draft_set_name,
            "draft_set_sha256": self.draft_set_sha256,
            "review_id": self.review_id,
            "review_sha256": self.review_sha256,
            "source_operation_ids": list(sorted(set(self.source_operation_ids))),
            "approved_draft_ids": list(sorted(set(self.approved_draft_ids))),
            "approved_payload_drafts": [
                dict(d) for d in sorted(self.approved_payload_drafts, key=lambda x: str(x.get("draft_id", "")))
            ],
            "approved_assertion_drafts": [
                dict(a) for a in sorted(self.approved_assertion_drafts, key=lambda x: str(x.get("draft_id", "")))
            ],
            "binding_templates": [dict(t) for t in self.binding_templates],
            "advisory_only": self.advisory_only,
            "auto_imported": self.auto_imported,
            "executable": self.executable,
        }

    def content_sha256(self) -> str:
        return _canonical_sha256(self._canonical_body())

    def to_dict(self) -> dict[str, Any]:
        body = self._canonical_body()
        body["content_sha256"] = self.content_sha256()
        return body


def build_import_bundle(
    *,
    contract_id: str,
    contract_sha256: str,
    draft_set_name: str,
    draft_set_payload: Mapping[str, Any],
    review: ContractDraftReviewRecord,
    importer_id: str,
    imported_at: datetime | None = None,
) -> ApprovedContractImportBundle:
    """Validate provenance and review freshness, then build an approved-only bundle."""
    clean_contract_id = _req_non_empty("contract_id", contract_id)
    clean_contract_sha = _req_sha256("contract_sha256", contract_sha256)
    clean_ds_name = _req_non_empty("draft_set_name", draft_set_name)
    clean_importer = _req_non_empty("importer_id", importer_id)

    inventory = collect_draft_inventory(
        draft_set_payload,
        expected_contract_id=clean_contract_id,
        expected_contract_sha256=clean_contract_sha,
    )
    actual_ds_sha = compute_draft_set_sha256(draft_set_payload)

    if review.contract_id != clean_contract_id or review.contract_sha256 != clean_contract_sha:
        raise ValueError("Review record does not match the persisted contract identity/fingerprint.")
    if review.draft_set_name != clean_ds_name or review.draft_set_sha256 != actual_ds_sha:
        raise ValueError("Review record does not match the persisted draft set identity/fingerprint.")

    expected_ids = {did for did, _kind in inventory}
    reviewed_ids = {d.draft_id for d in review.decisions}
    if reviewed_ids != expected_ids:
        raise ValueError("Review record decision set does not match draft set inventory.")

    approved_set = set(review.approved_draft_ids())
    approved_payloads = tuple(
        json.loads(json.dumps(p))
        for p in sorted(draft_set_payload.get("payload_drafts", ()), key=lambda x: str(x.get("draft_id", "")))
        if p.get("draft_id") in approved_set
    )
    approved_assertions = tuple(
        json.loads(json.dumps(a))
        for a in sorted(draft_set_payload.get("assertion_drafts", ()), key=lambda x: str(x.get("draft_id", "")))
        if a.get("draft_id") in approved_set
    )

    op_ids: set[str] = set()
    for entry in (*approved_payloads, *approved_assertions):
        op_id = _extract_operation_id(entry)
        if op_id is not None:
            op_ids.add(op_id)

    raw_templates = draft_set_payload.get("binding_templates", ())
    kept_templates: list[dict[str, Any]] = []
    if isinstance(raw_templates, Sequence) and not isinstance(raw_templates, (str, bytes)):
        for tmpl in raw_templates:
            if not isinstance(tmpl, Mapping):
                continue
            t_op = tmpl.get("operation_id")
            if not op_ids or (isinstance(t_op, str) and t_op in op_ids):
                kept_templates.append(json.loads(json.dumps(dict(tmpl))))

    ts = (imported_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    review_sha = review.content_sha256()
    seed = f"{clean_contract_sha}|{actual_ds_sha}|{review_sha}|{clean_importer}|{ts.isoformat()}"
    import_id = f"imp-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:12]}"

    return ApprovedContractImportBundle(
        import_id=import_id,
        imported_at=ts,
        importer_id=clean_importer,
        reviewer_id=review.reviewer_id,
        contract_id=clean_contract_id,
        contract_sha256=clean_contract_sha,
        draft_set_name=clean_ds_name,
        draft_set_sha256=actual_ds_sha,
        review_id=review.review_id,
        review_sha256=review_sha,
        source_operation_ids=tuple(sorted(op_ids)),
        approved_draft_ids=tuple(sorted(approved_set)),
        approved_payload_drafts=approved_payloads,
        approved_assertion_drafts=approved_assertions,
        binding_templates=tuple(kept_templates),
    )


def serialize_import_bundle(bundle: ApprovedContractImportBundle) -> dict[str, Any]:
    return bundle.to_dict()


def deserialize_import_bundle(payload: Mapping[str, Any]) -> ApprovedContractImportBundle:
    if not isinstance(payload, Mapping):
        raise ValueError("Import bundle payload must be a mapping.")
    unknown = set(payload.keys()) - _BUNDLE_KEYS
    if unknown:
        raise ValueError(f"Unknown field(s) in import bundle: {sorted(unknown)}.")

    raw_ts = _req_non_empty("imported_at", payload.get("imported_at"))
    try:
        dt = datetime.fromisoformat(raw_ts)
    except ValueError as exc:
        raise ValueError(f"Invalid imported_at ISO timestamp: {raw_ts!r}.") from exc
    if dt.tzinfo is None:
        raise ValueError("imported_at must include timezone offset.")

    def _tuple_dicts(key: str) -> tuple[dict[str, Any], ...]:
        raw = payload.get(key, ())
        if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
            raise ValueError(f"{key} must be a sequence.")
        out: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, Mapping):
                raise ValueError(f"Entries in {key} must be mappings.")
            out.append(dict(item))
        return tuple(out)

    def _tuple_strs(key: str) -> tuple[str, ...]:
        raw = payload.get(key, ())
        if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
            raise ValueError(f"{key} must be a sequence.")
        return tuple(_req_non_empty(f"{key}[]", item) for item in raw)

    bundle = ApprovedContractImportBundle(
        import_id=payload.get("import_id", ""),
        imported_at=dt,
        importer_id=payload.get("importer_id", ""),
        reviewer_id=payload.get("reviewer_id", ""),
        contract_id=payload.get("contract_id", ""),
        contract_sha256=payload.get("contract_sha256", ""),
        draft_set_name=payload.get("draft_set_name", ""),
        draft_set_sha256=payload.get("draft_set_sha256", ""),
        review_id=payload.get("review_id", ""),
        review_sha256=payload.get("review_sha256", ""),
        source_operation_ids=_tuple_strs("source_operation_ids"),
        approved_draft_ids=_tuple_strs("approved_draft_ids"),
        approved_payload_drafts=_tuple_dicts("approved_payload_drafts"),
        approved_assertion_drafts=_tuple_dicts("approved_assertion_drafts"),
        binding_templates=_tuple_dicts("binding_templates"),
        advisory_only=payload.get("advisory_only"),  # type: ignore[arg-type]
        auto_imported=payload.get("auto_imported"),  # type: ignore[arg-type]
        executable=payload.get("executable"),  # type: ignore[arg-type]
        schema_version=payload.get("schema_version", ""),
    )

    stored_sha = _req_sha256("content_sha256", payload.get("content_sha256"))
    if bundle.content_sha256() != stored_sha:
        raise ValueError("Import bundle content_sha256 mismatch (corrupted or tampered).")
    return bundle


class ContractImportStalenessStatus(StrEnum):
    """Deterministic staleness classification for a persisted import bundle (M20.8C)."""

    CURRENT = "current"
    STALE = "stale"
    CONTRACT_NOT_FOUND = "contract_not_found"
    INVALID_BUNDLE = "invalid_bundle"
    UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True)
class ContractImportStalenessResult:
    """Immutable read-only staleness check result comparing SHA-256 fingerprints."""

    import_name: str
    status: ContractImportStalenessStatus
    import_id: str | None = None
    contract_name: str | None = None
    contract_id: str | None = None
    recorded_contract_sha256: str | None = None
    current_contract_sha256: str | None = None
    message: str = ""
    recommended_action: str = ""
    advisory_only: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "import_name", _req_non_empty("import_name", self.import_name))
        if not isinstance(self.status, ContractImportStalenessStatus):
            raise ValueError("status must be a ContractImportStalenessStatus.")
        if self.advisory_only is not True:
            raise ValueError("ContractImportStalenessResult must remain advisory_only=True.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "import_name": self.import_name,
            "status": self.status.value,
            "import_id": self.import_id,
            "contract_name": self.contract_name,
            "contract_id": self.contract_id,
            "recorded_contract_sha256": self.recorded_contract_sha256,
            "current_contract_sha256": self.current_contract_sha256,
            "message": self.message,
            "recommended_action": self.recommended_action,
            "advisory_only": self.advisory_only,
        }
