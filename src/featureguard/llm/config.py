"""Explicit configuration for FeatureGuard LLM providers."""

from dataclasses import dataclass
import ipaddress
import math
from urllib.parse import urlsplit

from featureguard.safety import IPClassification, classify_ip_address, validate_target_url


DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_MAX_RESPONSE_BYTES = 512 * 1024
DEFAULT_MAX_RETRIES = 1
SUPPORTED_PROVIDERS = frozenset({"ollama"})


def _validate_local_ollama_url(url: str) -> str:
    cleaned = validate_target_url(url, allow_private_network=False, allow_loopback=True)
    parsed = urlsplit(cleaned)
    if parsed.query or parsed.fragment:
        raise ValueError("Ollama base_url must not contain query parameters or fragments.")

    raw_host = (parsed.hostname or "").lower()
    hostname = raw_host[:-1] if raw_host.endswith(".") else raw_host
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError as exc:
        raise ValueError(
            f"Unsupported Ollama host {hostname!r}: only literal loopback IP addresses "
            "(e.g., 127.0.0.1 or ::1) are permitted."
        ) from exc
    if classify_ip_address(ip) is not IPClassification.LOOPBACK:
        raise ValueError(
            f"Unsupported Ollama IP {ip}: only literal loopback IP addresses are permitted."
        )
    return cleaned.rstrip("/")


@dataclass(frozen=True)
class LLMConfig:
    """Immutable LLM provider configuration with local-only safety defaults."""

    model: str
    provider: str = "ollama"
    base_url: str = DEFAULT_OLLAMA_BASE_URL
    timeout_s: float = 30.0
    allow_cloud_fallback: bool = False
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_retries: int = DEFAULT_MAX_RETRIES

    def __post_init__(self) -> None:
        if not isinstance(self.provider, str) or not self.provider.strip():
            raise ValueError("provider must be a non-empty string.")
        normalized_provider = self.provider.strip().lower()
        if normalized_provider not in SUPPORTED_PROVIDERS:
            raise ValueError(
                f"Unsupported provider {self.provider!r}: expected one of "
                f"{', '.join(sorted(SUPPORTED_PROVIDERS))}."
            )

        if not isinstance(self.model, str) or not self.model.strip():
            raise ValueError("model must be explicitly configured as a non-empty string.")

        if isinstance(self.timeout_s, bool) or not isinstance(self.timeout_s, (int, float)):
            raise ValueError("timeout_s must be a finite positive number.")
        timeout = float(self.timeout_s)
        if math.isnan(timeout) or math.isinf(timeout) or timeout <= 0.0:
            raise ValueError("timeout_s must be a finite positive number.")

        if not isinstance(self.allow_cloud_fallback, bool):
            raise ValueError("allow_cloud_fallback must be a boolean.")
        if self.allow_cloud_fallback:
            raise ValueError(
                "Automatic cloud fallback is disabled and no cloud provider is supported."
            )

        if (
            isinstance(self.max_response_bytes, bool)
            or not isinstance(self.max_response_bytes, int)
            or self.max_response_bytes <= 0
        ):
            raise ValueError("max_response_bytes must be a positive integer.")

        if (
            isinstance(self.max_retries, bool)
            or not isinstance(self.max_retries, int)
            or self.max_retries < 0
        ):
            raise ValueError("max_retries must be a non-negative integer.")

        validated_url = _validate_local_ollama_url(self.base_url)

        object.__setattr__(self, "provider", normalized_provider)
        object.__setattr__(self, "model", self.model.strip())
        object.__setattr__(self, "base_url", validated_url)
        object.__setattr__(self, "timeout_s", timeout)
