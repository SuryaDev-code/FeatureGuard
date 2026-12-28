"""Local Ollama HTTP provider using HTTPX."""

from collections.abc import Callable
import json
import time
from typing import Any

import httpx

from featureguard.llm.base import (
    LLMConnectionError,
    LLMRequest,
    LLMResponse,
    LLMResponseError,
    LLMTimeoutError,
    ProviderHealthResult,
)
from featureguard.llm.config import LLMConfig


def _read_bounded_json_object(
    response: httpx.Response,
    max_response_bytes: int,
) -> dict[str, Any]:
    """Stream response body up to max_response_bytes and parse a JSON object."""
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes(chunk_size=8192):
        if not chunk:
            continue
        total += len(chunk)
        if total > max_response_bytes:
            raise LLMResponseError(
                f"Ollama response exceeded max_response_bytes ({max_response_bytes})."
            )
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise LLMResponseError("Ollama returned malformed JSON.") from exc

    if not isinstance(data, dict):
        raise LLMResponseError("Ollama response JSON must be an object.")
    return data


def _model_matches(configured_model: str, candidate_name: object) -> bool:
    if not isinstance(candidate_name, str) or not candidate_name.strip():
        return False
    cand = candidate_name.strip()
    if cand == configured_model:
        return True
    if ":" not in configured_model and cand == f"{configured_model}:latest":
        return True
    return False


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
            raise ValueError(
                f"OllamaProvider requires provider='ollama', got {config.provider!r}."
            )
        self._config = config
        self._transport = transport
        self._clock = clock or time.monotonic

    def check_health(self) -> ProviderHealthResult:
        """Check local Ollama server reachability and configured model availability."""
        endpoint = f"{self._config.base_url}/api/tags"
        try:
            with httpx.Client(
                transport=self._transport,
                follow_redirects=False,
                trust_env=False,
                timeout=httpx.Timeout(self._config.timeout_s),
            ) as client:
                with client.stream("GET", endpoint) as response:
                    if 300 <= response.status_code < 400:
                        return ProviderHealthResult(
                            provider=self._config.provider,
                            model=self._config.model,
                            server_reachable=False,
                            model_available=False,
                            detail=f"Ollama endpoint returned unexpected redirect HTTP {response.status_code}.",
                        )
                    if response.status_code >= 400:
                        return ProviderHealthResult(
                            provider=self._config.provider,
                            model=self._config.model,
                            server_reachable=True,
                            model_available=False,
                            detail=f"Ollama /api/tags returned HTTP {response.status_code}.",
                        )
                    data = _read_bounded_json_object(
                        response, self._config.max_response_bytes
                    )
        except httpx.TimeoutException:
            return ProviderHealthResult(
                provider=self._config.provider,
                model=self._config.model,
                server_reachable=False,
                model_available=False,
                detail="Ollama health check timed out.",
            )
        except httpx.DecodingError:
            return ProviderHealthResult(
                provider=self._config.provider,
                model=self._config.model,
                server_reachable=True,
                model_available=False,
                detail="Ollama returned an undecodable health-check response.",
            )
        except httpx.HTTPError:
            return ProviderHealthResult(
                provider=self._config.provider,
                model=self._config.model,
                server_reachable=False,
                model_available=False,
                detail="Failed to connect to local Ollama endpoint.",
            )
        except LLMResponseError as exc:
            return ProviderHealthResult(
                provider=self._config.provider,
                model=self._config.model,
                server_reachable=True,
                model_available=False,
                detail=str(exc),
            )

        models_raw = data.get("models")
        if not isinstance(models_raw, list):
            return ProviderHealthResult(
                provider=self._config.provider,
                model=self._config.model,
                server_reachable=True,
                model_available=False,
                detail="Ollama /api/tags response missing 'models' list.",
            )

        available = any(
            isinstance(entry, dict)
            and (
                _model_matches(self._config.model, entry.get("name"))
                or _model_matches(self._config.model, entry.get("model"))
            )
            for entry in models_raw
        )
        detail = (
            f"Model {self._config.model!r} is available."
            if available
            else f"Model {self._config.model!r} is not installed on local Ollama."
        )
        return ProviderHealthResult(
            provider=self._config.provider,
            model=self._config.model,
            server_reachable=True,
            model_available=available,
            detail=detail,
        )

    def generate(self, request: LLMRequest) -> LLMResponse:
        """Send a bounded non-streaming chat completion request to Ollama /api/chat."""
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
        if request.response_schema is not None:
            payload["format"] = dict(request.response_schema)
        elif request.response_format == "json":
            payload["format"] = "json"
        if request.think is not None:
            payload["think"] = request.think

        effective_timeout = (
            request.timeout_s if request.timeout_s is not None else self._config.timeout_s
        )
        endpoint = f"{self._config.base_url}/api/chat"
        max_attempts = 1 + self._config.max_retries
        start = self._clock()
        attempt_timeout = effective_timeout

        with httpx.Client(
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            for attempt in range(1, max_attempts + 1):
                try:
                    with client.stream(
                        "POST",
                        endpoint,
                        json=payload,
                        timeout=httpx.Timeout(attempt_timeout),
                    ) as response:
                        if 300 <= response.status_code < 400:
                            raise LLMResponseError(
                                f"Ollama returned unexpected redirect HTTP {response.status_code}."
                            )
                        if response.status_code >= 400:
                            raise LLMResponseError(
                                f"Ollama returned HTTP {response.status_code}."
                            )
                        data = _read_bounded_json_object(
                            response, self._config.max_response_bytes
                        )
                    break
                except httpx.DecodingError as exc:
                    raise LLMResponseError(
                        "Ollama returned an undecodable response stream."
                    ) from exc
                except httpx.TimeoutException as exc:
                    if attempt >= max_attempts:
                        raise LLMTimeoutError(
                            f"Ollama request timed out after {effective_timeout}s."
                        ) from exc
                    elapsed = self._clock() - start
                    remaining = effective_timeout - elapsed
                    if remaining <= 0:
                        raise LLMTimeoutError(
                            f"Ollama request exceeded overall timeout budget ({effective_timeout}s)."
                        ) from exc
                    attempt_timeout = remaining
                except httpx.HTTPError as exc:
                    if attempt >= max_attempts:
                        raise LLMConnectionError(
                            "Failed to communicate with local Ollama endpoint."
                        ) from exc
                    elapsed = self._clock() - start
                    remaining = effective_timeout - elapsed
                    if remaining <= 0:
                        raise LLMTimeoutError(
                            f"Ollama request exceeded overall timeout budget ({effective_timeout}s)."
                        ) from exc
                    attempt_timeout = remaining

        elapsed_ms = max(0.0, (self._clock() - start) * 1000.0)

        if "done" in data and data["done"] is not True:
            raise LLMResponseError("Ollama response was incomplete (done is not true).")

        raw_done_reason = data.get("done_reason")
        finish_reason = raw_done_reason if isinstance(raw_done_reason, str) else None
        if finish_reason == "length":
            raise LLMResponseError(
                "Ollama response was truncated (done_reason='length')."
            )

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
            finish_reason=finish_reason,
            truncated=False,
        )
