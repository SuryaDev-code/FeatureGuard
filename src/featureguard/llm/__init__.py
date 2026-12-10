"""Provider-neutral LLM abstraction for FeatureGuard."""

from featureguard.llm.base import (
    LLMConnectionError,
    LLMError,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    LLMResponseError,
    LLMTimeoutError,
)
from featureguard.llm.config import DEFAULT_OLLAMA_BASE_URL, LLMConfig
from featureguard.llm.ollama import OllamaProvider

__all__ = [
    "DEFAULT_OLLAMA_BASE_URL",
    "LLMConfig",
    "LLMConnectionError",
    "LLMError",
    "LLMProvider",
    "LLMRequest",
    "LLMResponse",
    "LLMResponseError",
    "LLMTimeoutError",
    "OllamaProvider",
]
