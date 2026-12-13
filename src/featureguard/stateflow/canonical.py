"""Deterministic canonical JSON serialization and SHA-256 hashing (sf-canon-v1.0).

Implements the M7.3 canonicalization contract:
- UTF-8 encoding with NFC Unicode normalization on all strings and keys.
- Sorted object keys, compact separators (',' and ':'), explicit nulls.
- Strict int/bool separation, -0.0 -> 0.0 normalization, NaN/Inf rejection.
- Explicit Enum, MappingProxyType, tuple, and dataclass handling.
- Rejects unsupported types and post-NFC key collisions without repr()/str().
"""

from collections.abc import Mapping
from dataclasses import fields, is_dataclass
from enum import Enum
import hashlib
import json
import math
from typing import Any
import unicodedata

from featureguard.stateflow.models import StateModel


CANONICALIZATION_VERSION = "sf-canon-v1.0"


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def canonicalize_value(value: object) -> Any:
    """Convert a supported value into a deterministic JSON-serializable structure."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, Enum):
        if isinstance(value.value, str):
            return _nfc(value.value)
        return canonicalize_value(value.value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("Non-finite float values (NaN/Inf) cannot be canonicalized.")
        if value == 0.0:
            return 0.0
        return value
    if isinstance(value, str):
        return _nfc(value)
    if isinstance(value, (list, tuple)):
        return [canonicalize_value(item) for item in value]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError(
                    f"Canonical mapping keys must be strings, got {type(k).__name__}."
                )
            norm_k = _nfc(k)
            if norm_k in out:
                raise ValueError(
                    f"Canonicalization key collision after NFC normalization: {norm_k!r}."
                )
            out[norm_k] = canonicalize_value(v)
        return {k: out[k] for k in sorted(out)}
    if is_dataclass(value) and not isinstance(value, type):
        dc_out: dict[str, Any] = {}
        for f in fields(value):
            norm_k = _nfc(f.name)
            dc_out[norm_k] = canonicalize_value(getattr(value, f.name))
        return {k: dc_out[k] for k in sorted(dc_out)}
    raise ValueError(
        f"Unsupported type for canonicalization: {type(value).__name__}."
    )


def canonical_json_bytes(value: object) -> bytes:
    """Serialize a supported value to canonical UTF-8 JSON bytes."""
    normalized = canonicalize_value(value)
    text = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return text.encode("utf-8")


def canonical_sha256(value: object) -> str:
    """Return lowercase hex SHA-256 digest of canonical UTF-8 JSON bytes."""
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def canonical_state_model_payload(model: StateModel) -> dict[str, Any]:
    """Build canonical payload for StateModel, sorting unordered ID-keyed collections."""
    if not isinstance(model, StateModel):
        raise ValueError("model must be a StateModel instance.")
    return {
        "canonicalization_version": CANONICALIZATION_VERSION,
        "dependencies": [
            canonicalize_value(d)
            for d in sorted(model.dependencies, key=lambda x: _nfc(x.dependency_id))
        ],
        "entities": [
            canonicalize_value(e)
            for e in sorted(model.entities, key=lambda x: _nfc(x.entity_id))
        ],
        "invariants": [
            canonicalize_value(i)
            for i in sorted(model.invariants, key=lambda x: _nfc(x.invariant_id))
        ],
        "model_id": _nfc(model.model_id),
        "spec_id": _nfc(model.spec_id),
        "transitions": [
            canonicalize_value(t)
            for t in sorted(model.transitions, key=lambda x: _nfc(x.transition_id))
        ],
        "unresolved_gaps": sorted(_nfc(g) for g in model.unresolved_gaps),
        "variables": [
            canonicalize_value(v)
            for v in sorted(model.variables, key=lambda x: _nfc(x.var_id))
        ],
    }


def canonical_state_model_sha256(model: StateModel) -> str:
    """Return deterministic SHA-256 digest of a StateModel."""
    return canonical_sha256(canonical_state_model_payload(model))
