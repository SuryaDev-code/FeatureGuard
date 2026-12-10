"""Local Ollama HTTP provider using HTTPX."""

from collections.abc import Callable
import time
from typing import Any

import httpx

from featureguard.llm.base import (
    LLMConnectionError,
    LLMRequest,
    LLMResponse,
    LLMResponseError,
    LLMTimeoutError,
)
from featureguard.llm.config import LLMConfig


class OllamaProvider:
    """LLMProvider implementation backed by Ollama's local /api/chat endpoint."""

    def __init__(
        self,
        config: LLMConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if config.provider != "ollama":
            raise ValueError(f"OllamaProvider requires provider='ollama', got {config.provider!r}.")
        self._config = config
        self._transport = transport
        self._clock = clock or time.monotonic

    def generate(self, request: LLMRequest) -> LLMResponse:
        """Send a non-streaming chat completion request to Ollama /api/chat."""
        messages: list[dict[str, str]] = []
        if request.system_prompt.strip():
            messages.append({"role": "system", "content": request.system_prompt})
        messages.append({"role": "user", "content": request.user_prompt})

        payload: dict[str, Any] = {
            "model": self._config.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": request.temperature},
        }
        if request.response_format == "json":
            payload["format"] = "json"

        effective_timeout = (
            request.timeout_s if request.timeout_s is not None else self._config.timeout_s
        )
        endpoint = f"{self._config.base_url}/api/chat"
        start = self._clock()

        try:
            with httpx.Client(
                transport=self._transport,
                follow_redirects=False,
                trust_env=False,
                timeout=httpx.Timeout(effective_timeout),
            ) as client:
                response = client.post(endpoint, json=payload)
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(
                f"Ollama request timed out after {effective_timeout}s."
            ) from exc
        except httpx.HTTPError as exc:
            raise LLMConnectionError(
                "Failed to communicate with local Ollama endpoint."
            ) from exc

        elapsed_ms = max(0.0, (self._clock() - start) * 1000.0)

        if response.status_code >= 400:
            raise LLMResponseError(
                f"Ollama returned HTTP {response.status_code}."
            )

        try:
            data = response.json()
        except ValueError as exc:
            raise LLMResponseError("Ollama returned malformed JSON.") from exc

        if not isinstance(data, dict):
            raise LLMResponseError("Ollama response JSON must be an object.")

        message = data.get("message")
        if not isinstance(message, dict):
            raise LLMResponseError("Ollama response missing 'message' object.")

        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            raise LLMResponseError("Ollama response missing generated 'message.content'.")

        return LLMResponse(
            raw_text=content,
            provider=self._config.provider,
            model=self._config.model,
            latency_ms=elapsed_ms,
        )
