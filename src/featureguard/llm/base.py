"""Provider-neutral LLM request, response, error, and protocol definitions."""

from collections.abc import Mapping
from dataclasses import dataclass
import math
from typing import Any, Protocol, runtime_checkable


class LLMError(Exception):
    """Base exception for LLM provider failures."""


class LLMConnectionError(LLMError):
    """Raised when connecting to an LLM provider fails."""


class LLMTimeoutError(LLMError):
    """Raised when an LLM provider request times out."""


class LLMResponseError(LLMError):
    """Raised when an LLM provider returns an HTTP error or malformed/empty payload."""


@dataclass(frozen=True)
class LLMRequest:
    """Provider-neutral structured generation request."""

    user_prompt: str
    system_prompt: str = ""
    response_format: str | None = "json"
    response_schema: Mapping[str, Any] | None = None
    think: bool | None = None
    temperature: float = 0.0
    timeout_s: float | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.user_prompt, str) or not self.user_prompt.strip():
            raise ValueError("user_prompt must be a non-empty string.")
        if not isinstance(self.system_prompt, str):
            raise ValueError("system_prompt must be a string.")
        if self.response_format is not None and self.response_format not in ("json", "text"):
            raise ValueError(
                f"Unsupported response_format {self.response_format!r}: expected 'json', 'text', or None."
            )
        if self.response_schema is not None and not isinstance(self.response_schema, Mapping):
            raise ValueError("response_schema must be a mapping or None.")
        if self.think is not None and not isinstance(self.think, bool):
            raise ValueError("think must be a bool or None.")
        if isinstance(self.temperature, bool) or not isinstance(self.temperature, (int, float)):
            raise ValueError("temperature must be a finite number between 0.0 and 2.0.")
        temp = float(self.temperature)
        if math.isnan(temp) or math.isinf(temp) or not (0.0 <= temp <= 2.0):
            raise ValueError("temperature must be a finite number between 0.0 and 2.0.")
        object.__setattr__(self, "temperature", temp)

        if self.timeout_s is not None:
            if isinstance(self.timeout_s, bool) or not isinstance(self.timeout_s, (int, float)):
                raise ValueError("timeout_s must be a finite positive number.")
            timeout = float(self.timeout_s)
            if math.isnan(timeout) or math.isinf(timeout) or timeout <= 0.0:
                raise ValueError("timeout_s must be a finite positive number.")
            object.__setattr__(self, "timeout_s", timeout)


@dataclass(frozen=True)
class LLMResponse:
    """Provider-neutral generation response."""

    raw_text: str
    provider: str
    model: str
    latency_ms: float
    finish_reason: str | None = None
    truncated: bool = False


@dataclass(frozen=True)
class ProviderHealthResult:
    """Distinguishes provider server reachability from configured model availability."""

    provider: str
    model: str
    server_reachable: bool
    model_available: bool
    detail: str = ""


@runtime_checkable
class SupportsHealthCheck(Protocol):
    """Optional protocol for providers supporting server/model readiness checks."""

    def check_health(self) -> ProviderHealthResult:
        """Check whether the provider server and configured model are available."""
        ...


@runtime_checkable
class LLMProvider(Protocol):
    """Protocol implemented by all FeatureGuard LLM providers."""

    def generate(self, request: LLMRequest) -> LLMResponse:
        """Execute a structured generation request and return an LLMResponse."""
        ...
