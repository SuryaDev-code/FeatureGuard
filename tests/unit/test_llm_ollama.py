"""Offline unit tests for the LLM provider abstraction and OllamaProvider."""

from dataclasses import FrozenInstanceError
import json
import math
import unittest

import httpx

from featureguard.llm import (
    DEFAULT_OLLAMA_BASE_URL,
    LLMConfig,
    LLMConnectionError,
    LLMError,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    LLMResponseError,
    LLMTimeoutError,
    OllamaProvider,
)


class _TrackingMockTransport(httpx.MockTransport):
    """MockTransport that tracks close() calls."""

    def __init__(self, handler: object) -> None:
        super().__init__(handler)  # type: ignore[arg-type]
        self.closed = False

    def close(self) -> None:
        self.closed = True
        super().close()


class TestLLMConfig(unittest.TestCase):
    """Tests for LLMConfig validation and local-only safety defaults."""

    def test_valid_config_defaults_and_immutability(self) -> None:
        cfg = LLMConfig(model="  llama3.1  ")
        self.assertEqual(cfg.provider, "ollama")
        self.assertEqual(cfg.model, "llama3.1")
        self.assertEqual(cfg.base_url, DEFAULT_OLLAMA_BASE_URL)
        self.assertEqual(cfg.timeout_s, 30.0)
        self.assertFalse(cfg.allow_cloud_fallback)

        with self.assertRaises(FrozenInstanceError):
            cfg.model = "other"  # type: ignore[misc]

    def test_missing_model_rejected(self) -> None:
        for bad_model in ("", "   "):
            with self.subTest(bad_model=bad_model):
                with self.assertRaises(ValueError):
                    LLMConfig(model=bad_model)

    def test_unsupported_provider_and_cloud_fallback_rejected(self) -> None:
        with self.assertRaises(ValueError):
            LLMConfig(model="gpt-4o", provider="openai")
        with self.assertRaises(ValueError):
            LLMConfig(model="llama3.1", allow_cloud_fallback=True)
        with self.assertRaises(ValueError):
            LLMConfig(model="llama3.1", base_url="https://api.example.com")
        with self.assertRaises(ValueError):
            LLMConfig(model="llama3.1", base_url="http://localhost:11434")
        with self.assertRaises(ValueError):
            LLMConfig(model="llama3.1", base_url="http://127.0.0.1:11434?x=1")
        with self.assertRaises(ValueError):
            LLMConfig(model="llama3.1", base_url="http://127.0.0.1:11434#frag")
        # IPv6 loopback literal is accepted
        v6_cfg = LLMConfig(model="llama3.1", base_url="http://[::1]:11434")
        self.assertEqual(v6_cfg.base_url, "http://[::1]:11434")

    def test_request_validation_rejects_bad_temperature_timeout_and_format(self) -> None:
        for bad_temp in (-0.1, 2.1, True, math.nan, math.inf):
            with self.subTest(bad_temp=bad_temp):
                with self.assertRaises(ValueError):
                    LLMRequest(user_prompt="Hi", temperature=bad_temp)  # type: ignore[arg-type]
        for bad_timeout in (0.0, -1.0, True, math.nan, math.inf):
            with self.subTest(bad_timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    LLMRequest(user_prompt="Hi", timeout_s=bad_timeout)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            LLMRequest(user_prompt="Hi", response_format="xml")
        with self.assertRaises(ValueError):
            LLMRequest(user_prompt="   ")

    def test_invalid_timeout_rejected(self) -> None:
        for bad_timeout in (0, -5.0, True, math.nan, math.inf):
            with self.subTest(bad_timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    LLMConfig(model="llama3.1", timeout_s=bad_timeout)  # type: ignore[arg-type]


class TestOllamaProvider(unittest.TestCase):
    """Offline tests for OllamaProvider using httpx.MockTransport."""

    def test_protocol_conformance_and_payload_with_system_and_json_format(self) -> None:
        captured: dict[str, object] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["method"] = request.method
            captured["payload"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={"message": {"role": "assistant", "content": '{"ok": true}'}},
            )

        transport = _TrackingMockTransport(handler)
        ticks = iter([10.0, 10.25])
        provider = OllamaProvider(
            LLMConfig(model="qwen2.5:7b"),
            transport=transport,
            clock=lambda: next(ticks),
        )
        self.assertIsInstance(provider, LLMProvider)

        req = LLMRequest(
            system_prompt="Return strict JSON.",
            user_prompt="Split requirement.",
            response_format="json",
            temperature=0.2,
        )
        resp = provider.generate(req)

        self.assertIsInstance(resp, LLMResponse)
        self.assertEqual(captured["method"], "POST")
        self.assertEqual(captured["url"], "http://127.0.0.1:11434/api/chat")
        self.assertEqual(
            captured["payload"],
            {
                "model": "qwen2.5:7b",
                "messages": [
                    {"role": "system", "content": "Return strict JSON."},
                    {"role": "user", "content": "Split requirement."},
                ],
                "stream": False,
                "options": {"temperature": 0.2},
                "format": "json",
            },
        )
        self.assertEqual(resp.raw_text, '{"ok": true}')
        self.assertEqual(resp.provider, "ollama")
        self.assertEqual(resp.model, "qwen2.5:7b")
        self.assertAlmostEqual(resp.latency_ms, 250.0)
        self.assertTrue(transport.closed)

    def test_empty_system_prompt_and_text_format_omit_system_and_format(self) -> None:
        captured_payload: dict[str, object] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured_payload.update(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"message": {"content": "hello"}})

        provider = OllamaProvider(
            LLMConfig(model="mistral"),
            transport=_TrackingMockTransport(handler),
        )
        resp = provider.generate(
            LLMRequest(user_prompt="Hi", system_prompt="   ", response_format="text")
        )
        self.assertEqual(resp.raw_text, "hello")
        self.assertEqual(captured_payload["messages"], [{"role": "user", "content": "Hi"}])
        self.assertNotIn("format", captured_payload)

    def test_connection_timeout_and_http_errors_do_not_leak_prompt(self) -> None:
        secret_prompt = "CONFIDENTIAL_PROJECT_SPEC_XYZ"

        def conn_err(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

        def timeout_err(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out", request=request)

        def http_err(_r: httpx.Request) -> httpx.Response:
            return httpx.Response(503, text="secret internal trace")

        for handler, expected_exc in (
            (conn_err, LLMConnectionError),
            (timeout_err, LLMTimeoutError),
            (http_err, LLMResponseError),
        ):
            transport = _TrackingMockTransport(handler)
            provider = OllamaProvider(LLMConfig(model="llama3.1"), transport=transport)
            with self.subTest(expected_exc=expected_exc.__name__):
                with self.assertRaises(expected_exc) as ctx:
                    provider.generate(LLMRequest(user_prompt=secret_prompt))
                self.assertIsInstance(ctx.exception, LLMError)
                self.assertNotIn(secret_prompt, str(ctx.exception))
                self.assertNotIn("secret internal trace", str(ctx.exception))
                self.assertTrue(transport.closed)
        self.assertFalse(issubclass(LLMTimeoutError, LLMConnectionError))

    def test_malformed_json_and_missing_content_raise_response_error(self) -> None:
        bad_responses = [
            httpx.Response(200, content=b"not-json"),
            httpx.Response(200, json=["not", "a", "dict"]),
            httpx.Response(200, json={"done": True}),
            httpx.Response(200, json={"message": "not-a-dict"}),
            httpx.Response(200, json={"message": {"role": "assistant", "content": "   "}}),
        ]
        for bad_resp in bad_responses:
            transport = _TrackingMockTransport(lambda _r, resp=bad_resp: resp)
            provider = OllamaProvider(LLMConfig(model="llama3.1"), transport=transport)
            with self.subTest(bad_resp=bad_resp.content):
                with self.assertRaises(LLMResponseError):
                    provider.generate(LLMRequest(user_prompt="Check"))
                self.assertTrue(transport.closed)


if __name__ == "__main__":
    unittest.main()
