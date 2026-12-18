"""Execution-boundary secret-reference domain contracts and allowlist resolver (M9.6A).

Important limitation:
    Python strings (``str``) are immutable and managed by CPython's allocator.
    ``ResolvedSecretMap`` avoids unnecessary copies, masks ``repr``/``str``, and
    clears its internal container after execution, but Python cannot guarantee
    cryptographic or OS-level memory zeroization.
"""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
import os
import re
from typing import Any


_ENV_PREFIX = "env:"
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_LOGICAL_KEY_RE = re.compile(r"^(?:env:)?[A-Za-z_][A-Za-z0-9_]*$")
_MAX_ENV_VAR_NAME_LEN = 128


class SecretReferenceError(ValueError):
    """Base error for secret-reference parsing and resolution failures."""


class MalformedSecretReferenceError(SecretReferenceError):
    """Raised when a secret reference violates canonical ``env:VAR_NAME`` syntax."""


class MissingSecretReferenceError(SecretReferenceError):
    """Raised when a referenced environment variable is not set."""


class EmptySecretReferenceError(SecretReferenceError):
    """Raised when a referenced environment variable is set to an empty string."""


def _has_control_or_whitespace(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


@dataclass(frozen=True)
class SecretReference:
    """Validated environment-variable reference (never stores or resolves values).

    Canonical syntax: ``env:FEATUREGUARD_TEST_TOKEN``
    """

    raw_ref: str
    env_var_name: str
    scheme: str = "env"
    is_secret: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.raw_ref, str) or not self.raw_ref:
            raise MalformedSecretReferenceError("Secret reference must be a non-empty string.")
        if _has_control_or_whitespace(self.raw_ref):
            raise MalformedSecretReferenceError(
                "Secret reference must not contain whitespace or control characters."
            )
        if self.scheme != "env":
            raise MalformedSecretReferenceError(
                f"Unsupported secret reference scheme {self.scheme!r}; expected 'env'."
            )
        if not isinstance(self.env_var_name, str) or not self.env_var_name:
            raise MalformedSecretReferenceError(
                "Environment variable name in secret reference must be non-empty."
            )
        if len(self.env_var_name) > _MAX_ENV_VAR_NAME_LEN:
            raise MalformedSecretReferenceError(
                f"Environment variable name exceeds {_MAX_ENV_VAR_NAME_LEN} characters."
            )
        if not _ENV_VAR_NAME_RE.match(self.env_var_name):
            raise MalformedSecretReferenceError(
                f"Invalid environment variable name {self.env_var_name!r} in secret reference."
            )
        expected_raw = f"{_ENV_PREFIX}{self.env_var_name}"
        if self.raw_ref != expected_raw:
            raise MalformedSecretReferenceError(
                f"Secret reference {self.raw_ref!r} must match canonical form {expected_raw!r}."
            )
        if not isinstance(self.is_secret, bool):
            raise MalformedSecretReferenceError("is_secret must be a boolean.")

    @classmethod
    def parse(cls, raw_ref: str, *, is_secret: bool = True) -> "SecretReference":
        """Parse and validate an ``env:VAR_NAME`` reference without resolving it."""
        if not isinstance(raw_ref, str):
            raise MalformedSecretReferenceError("Secret reference must be a string.")
        if not raw_ref:
            raise MalformedSecretReferenceError("Secret reference cannot be empty.")
        if _has_control_or_whitespace(raw_ref):
            raise MalformedSecretReferenceError(
                "Secret reference must not contain whitespace or control characters."
            )
        if ":" not in raw_ref:
            raise MalformedSecretReferenceError(
                f"Malformed secret reference {raw_ref!r}; expected 'env:<VAR_NAME>'."
            )
        scheme, var_name = raw_ref.split(":", 1)
        if scheme != "env":
            raise MalformedSecretReferenceError(
                f"Unsupported secret reference scheme {scheme!r}; expected 'env'."
            )
        return cls(
            raw_ref=raw_ref,
            env_var_name=var_name,
            scheme="env",
            is_secret=is_secret,
        )

    def __repr__(self) -> str:
        return f"SecretReference(raw_ref={self.raw_ref!r}, is_secret={self.is_secret!r})"

    def __str__(self) -> str:
        return self.raw_ref


class ResolvedSecretMap:
    """Ephemeral in-memory container for resolved runtime secrets.

    Masks values in ``repr``/``str`` and blocks pickle/copy serialization.
    Python cannot guarantee secure memory zeroization of immutable ``str`` objects;
    ``clear()`` only releases container references after execution.
    """

    __slots__ = ("_secret_keys", "_values")

    def __init__(
        self,
        values: Mapping[str, str] | None = None,
        *,
        secret_keys: frozenset[str] | None = None,
    ) -> None:
        copied: dict[str, str] = {}
        if values is not None:
            for key, val in values.items():
                if not isinstance(key, str) or not _LOGICAL_KEY_RE.match(key):
                    raise MalformedSecretReferenceError(
                        f"Invalid runtime secret key {key!r}."
                    )
                if not isinstance(val, str):
                    raise SecretReferenceError(
                        f"Resolved secret value for {key!r} must be a string."
                    )
                copied[key] = val
        self._values: dict[str, str] = copied
        if secret_keys is None:
            self._secret_keys: frozenset[str] = frozenset(copied.keys())
        else:
            self._secret_keys = frozenset(k for k in secret_keys if k in copied)

    def keys(self) -> tuple[str, ...]:
        """Return declared reference keys without exposing values."""
        return tuple(self._values.keys())

    def is_secret_key(self, key: str) -> bool:
        """Return whether ``key`` is marked sensitive for redaction."""
        return key in self._secret_keys

    def iter_execution_items(self) -> Iterator[tuple[str, str, bool]]:
        """Yield ``(key, value, is_secret)`` exclusively for execution-boundary injection."""
        for key, val in self._values.items():
            yield key, val, key in self._secret_keys

    def clear(self) -> None:
        """Release references to resolved values held by this container."""
        self._values.clear()

    def __len__(self) -> int:
        return len(self._values)

    def __contains__(self, key: object) -> bool:
        return key in self._values

    def __repr__(self) -> str:
        key_list = ", ".join(repr(k) for k in self._values)
        return f"ResolvedSecretMap(keys=[{key_list}], values=<REDACTED>)"

    def __str__(self) -> str:
        return "ResolvedSecretMap(<REDACTED>)"

    def __reduce__(self) -> tuple[Any, ...]:
        raise TypeError("ResolvedSecretMap cannot be pickled or serialized.")

    def __reduce_ex__(self, protocol: object) -> tuple[Any, ...]:
        raise TypeError("ResolvedSecretMap cannot be pickled or serialized.")

    def __getstate__(self) -> object:
        raise TypeError("ResolvedSecretMap cannot be serialized.")

    def __copy__(self) -> "ResolvedSecretMap":
        raise TypeError("ResolvedSecretMap cannot be copied.")

    def __deepcopy__(self, memo: object) -> "ResolvedSecretMap":
        raise TypeError("ResolvedSecretMap cannot be deep-copied.")


class SecretResolver:
    """Allowlist-only environment-variable resolver for execution boundaries.

    Resolves only explicitly declared ``SecretReference`` items via direct
    single-key lookup and never enumerates or copies ``os.environ``.
    """

    def __init__(self, *, environ: Mapping[str, str] | None = None) -> None:
        self._environ: Mapping[str, str] = os.environ if environ is None else environ

    def resolve(
        self,
        references: Sequence[SecretReference | str] | Mapping[str, SecretReference | str],
        *,
        allow_empty: bool = False,
    ) -> ResolvedSecretMap:
        """Resolve declared references into an ephemeral ``ResolvedSecretMap``."""
        parsed_entries: list[tuple[str, SecretReference]] = []

        if isinstance(references, Mapping):
            for key, raw_ref in references.items():
                if not isinstance(key, str) or not _LOGICAL_KEY_RE.match(key):
                    raise MalformedSecretReferenceError(
                        f"Invalid placeholder key {key!r} for secret reference."
                    )
                ref = (
                    raw_ref
                    if isinstance(raw_ref, SecretReference)
                    else SecretReference.parse(raw_ref)
                )
                parsed_entries.append((key, ref))
        else:
            for item in references:
                ref = item if isinstance(item, SecretReference) else SecretReference.parse(item)
                parsed_entries.append((ref.raw_ref, ref))

        resolved: dict[str, str] = {}
        secret_keys: set[str] = set()

        for key, ref in parsed_entries:
            val = self._environ.get(ref.env_var_name)
            if val is None:
                raise MissingSecretReferenceError(
                    f"Missing environment variable {ref.env_var_name!r} for reference {ref.raw_ref!r}."
                )
            if not isinstance(val, str):
                raise SecretReferenceError(
                    f"Environment variable {ref.env_var_name!r} for reference {ref.raw_ref!r} "
                    "must resolve to a string."
                )
            if val == "" and not allow_empty:
                raise EmptySecretReferenceError(
                    f"Environment variable {ref.env_var_name!r} for reference {ref.raw_ref!r} is empty."
                )
            resolved[key] = val
            if ref.is_secret:
                secret_keys.add(key)

        return ResolvedSecretMap(resolved, secret_keys=frozenset(secret_keys))
