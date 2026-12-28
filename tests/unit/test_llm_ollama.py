"""Offline unit tests for the LLM provider abstraction and OllamaProvider."""

from dataclasses import FrozenInstanceError
import json
import math
import unittest

import httpx

from featureguard.llm import (
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_RETRIES,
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
    ProviderHealthResult,
    SupportsHealthCheck,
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

        cfg = LLMConfig(model="llama3.1")
        self.assertEqual(cfg.max_response_bytes, DEFAULT_MAX_RESPONSE_BYTES)
        self.assertEqual(cfg.max_retries, DEFAULT_MAX_RETRIES)
        for bad_bytes in (0, -1, True):
            with self.assertRaises(ValueError):
                LLMConfig(model="llama3.1", max_response_bytes=bad_bytes)  # type: ignore[arg-type]
        for bad_retries in (-1, True):
            with self.assertRaises(ValueError):
                LLMConfig(model="llama3.1", max_retries=bad_retries)  # type: ignore[arg-type]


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

    def test_optional_health_check_and_fake_provider_compatibility(self) -> None:
        class _MinimalFakeProvider:
            def generate(self, request: LLMRequest) -> LLMResponse:
                return LLMResponse(
                    raw_text="ok",
                    provider="fake",
                    model="fake-1",
                    latency_ms=1.0,
                )

        fake = _MinimalFakeProvider()
        self.assertIsInstance(fake, LLMProvider)
        self.assertNotIsInstance(fake, SupportsHealthCheck)

        # Server unavailable
        p_down = OllamaProvider(
            LLMConfig(model="llama3.1"),
            transport=_TrackingMockTransport(
                lambda req: (_ for _ in ()).throw(httpx.ConnectError("refused", request=req))
            ),
        )
        self.assertIsInstance(p_down, SupportsHealthCheck)
        h_down = p_down.check_health()
        self.assertIsInstance(h_down, ProviderHealthResult)
        self.assertFalse(h_down.server_reachable)
        self.assertFalse(h_down.model_available)

        # Model missing (server reachable)
        p_missing = OllamaProvider(
            LLMConfig(model="qwen2.5:7b"),
            transport=_TrackingMockTransport(
                lambda _r: httpx.Response(200, json={"models": [{"name": "mistral:latest"}]})
            ),
        )
        h_missing = p_missing.check_health()
        self.assertTrue(h_missing.server_reachable)
        self.assertFalse(h_missing.model_available)

        # Model available (:latest tag match)
        p_ready = OllamaProvider(
            LLMConfig(model="llama3.1"),
            transport=_TrackingMockTransport(
                lambda _r: httpx.Response(200, json={"models": [{"name": "llama3.1:latest"}]})
            ),
        )
        h_ready = p_ready.check_health()
        self.assertTrue(h_ready.server_reachable)
        self.assertTrue(h_ready.model_available)

        # Health-check error does not leak raw response body
        p_err = OllamaProvider(
            LLMConfig(model="llama3.1"),
            transport=_TrackingMockTransport(
                lambda _r: httpx.Response(500, text="SECRET_HEALTH_STACKTRACE")
            ),
        )
        h_err = p_err.check_health()
        self.assertTrue(h_err.server_reachable)
        self.assertFalse(h_err.model_available)
        self.assertNotIn("SECRET_HEALTH_STACKTRACE", h_err.detail)

    def test_oversized_truncated_and_redirect_responses_rejected(self) -> None:
        # Oversized response
        big_payload = json.dumps({"message": {"content": "A" * 500}, "done": True}).encode("utf-8")
        p_big = OllamaProvider(
            LLMConfig(model="llama3.1", max_response_bytes=64),
            transport=_TrackingMockTransport(
                lambda _r: httpx.Response(200, content=big_payload)
            ),
        )
        with self.assertRaises(LLMResponseError):
            p_big.generate(LLMRequest(user_prompt="Hi"))

        # Truncated responses (done=False and done_reason='length')
        for body in (
            {"message": {"content": '{"a": 1}'}, "done": False},
            {"message": {"content": '{"a": 1}'}, "done": True, "done_reason": "length"},
        ):
            p_trunc = OllamaProvider(
                LLMConfig(model="llama3.1"),
                transport=_TrackingMockTransport(lambda _r, b=body: httpx.Response(200, json=b)),
            )
            with self.assertRaises(LLMResponseError):
                p_trunc.generate(LLMRequest(user_prompt="Hi"))

        # Redirect rejected without retrying
        calls = [0]

        def redir_handler(_r: httpx.Request) -> httpx.Response:
            calls[0] += 1
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/"})

        p_redir = OllamaProvider(
            LLMConfig(model="llama3.1", max_retries=2),
            transport=_TrackingMockTransport(redir_handler),
        )
        with self.assertRaises(LLMResponseError):
            p_redir.generate(LLMRequest(user_prompt="Hi"))
        self.assertEqual(calls[0], 1)

    def test_bounded_retry_and_overall_timeout_budget(self) -> None:
        # Transient ConnectError recovers on retry
        attempts = [0]

        def flaky_handler(request: httpx.Request) -> httpx.Response:
            attempts[0] += 1
            if attempts[0] == 1:
                raise httpx.ConnectError("transient", request=request)
            return httpx.Response(
                200,
                json={"message": {"content": "recovered"}, "done": True, "done_reason": "stop"},
            )

        ticks = iter([0.0, 0.5, 1.0])
        p_retry = OllamaProvider(
            LLMConfig(model="llama3.1", timeout_s=5.0, max_retries=1),
            transport=_TrackingMockTransport(flaky_handler),
            clock=lambda: next(ticks),
        )
        resp = p_retry.generate(LLMRequest(user_prompt="Hi"))
        self.assertEqual(attempts[0], 2)
        self.assertEqual(resp.raw_text, "recovered")
        self.assertEqual(resp.finish_reason, "stop")
        self.assertFalse(resp.truncated)

        # Retry budget exhausted by elapsed time
        budget_attempts = [0]

        def slow_fail(request: httpx.Request) -> httpx.Response:
            budget_attempts[0] += 1
            raise httpx.ConnectError("still down", request=request)

        budget_ticks = iter([0.0, 2.5])  # >= timeout_s=2.0 -> stops before retry
        p_budget = OllamaProvider(
            LLMConfig(model="llama3.1", timeout_s=2.0, max_retries=2),
            transport=_TrackingMockTransport(slow_fail),
            clock=lambda: next(budget_ticks),
        )
        with self.assertRaises(LLMTimeoutError):
            p_budget.generate(LLMRequest(user_prompt="Hi"))
        self.assertEqual(budget_attempts[0], 1)

    def test_adversarial_response_bounds_content_length_utf8_and_decoding_error(self) -> None:
        # 1. Exact max_response_bytes succeeds; +1 byte fails even if Content-Length lies
        exact_json = b'{"message":{"content":"ok"},"done":true}'
        p_exact = OllamaProvider(
            LLMConfig(model="llama3.1", max_response_bytes=len(exact_json)),
            transport=_TrackingMockTransport(
                lambda _r: httpx.Response(200, content=exact_json)
            ),
        )
        self.assertEqual(p_exact.generate(LLMRequest(user_prompt="Hi")).raw_text, "ok")

        over_by_one = exact_json + b" "
        p_lied_cl = OllamaProvider(
            LLMConfig(model="llama3.1", max_response_bytes=len(exact_json)),
            transport=_TrackingMockTransport(
                lambda _r: httpx.Response(
                    200,
                    headers={"Content-Length": "10"},
                    content=over_by_one,
                )
            ),
        )
        with self.assertRaises(LLMResponseError):
            p_lied_cl.generate(LLMRequest(user_prompt="Hi"))

        # 2. Empty body and invalid UTF-8
        for raw_bytes in (b"", b"\xff\xfe\xfd"):
            p_bad = OllamaProvider(
                LLMConfig(model="llama3.1"),
                transport=_TrackingMockTransport(
                    lambda _r, b=raw_bytes: httpx.Response(200, content=b)
                ),
            )
            with self.assertRaises(LLMResponseError):
                p_bad.generate(LLMRequest(user_prompt="Hi"))

        # 3. DecodingError is mapped to LLMResponseError without retrying
        dec_calls = [0]

        def decoding_err(request: httpx.Request) -> httpx.Response:
            dec_calls[0] += 1
            raise httpx.DecodingError("bad gzip", request=request)

        p_dec = OllamaProvider(
            LLMConfig(model="llama3.1", max_retries=2),
            transport=_TrackingMockTransport(decoding_err),
        )
        with self.assertRaises(LLMResponseError):
            p_dec.generate(LLMRequest(user_prompt="Hi"))
        self.assertEqual(dec_calls[0], 1)

        # 4. Non-boolean done="false" rejected
        p_nonbool = OllamaProvider(
            LLMConfig(model="llama3.1"),
            transport=_TrackingMockTransport(
                lambda _r: httpx.Response(200, json={"message": {"content": "x"}, "done": "false"})
            ),
        )
        with self.assertRaises(LLMResponseError):
            p_nonbool.generate(LLMRequest(user_prompt="Hi"))

    def test_retry_transport_lifecycle_zero_retries_and_model_tag_precision(self) -> None:
        # Transport must stay open across retries and close once at the end
        attempts = [0]
        closed_during_attempt_2: list[bool] = []

        class _LifecycleTransport(httpx.MockTransport):
            def __init__(self, fn: object) -> None:
                super().__init__(fn)  # type: ignore[arg-type]
                self.closed = False

            def close(self) -> None:
                self.closed = True
                super().close()

        def handler(request: httpx.Request) -> httpx.Response:
            attempts[0] += 1
            if attempts[0] == 1:
                raise httpx.ReadTimeout("slow", request=request)
            closed_during_attempt_2.append(transport.closed)
            return httpx.Response(200, json={"message": {"content": "ok"}, "done": True})

        transport = _LifecycleTransport(handler)
        ticks = iter([0.0, 0.2, 0.5])
        provider = OllamaProvider(
            LLMConfig(model="llama3.1:8b", timeout_s=5.0, max_retries=1),
            transport=transport,
            clock=lambda: next(ticks),
        )
        resp = provider.generate(LLMRequest(user_prompt="Hi"))
        self.assertEqual(resp.raw_text, "ok")
        self.assertEqual(closed_during_attempt_2, [False])
        self.assertTrue(transport.closed)

        # max_retries=0 never retries
        zero_calls = [0]

        def fail_once(request: httpx.Request) -> httpx.Response:
            zero_calls[0] += 1
            raise httpx.ConnectError("down", request=request)

        p_zero = OllamaProvider(
            LLMConfig(model="llama3.1:8b", max_retries=0),
            transport=_TrackingMockTransport(fail_once),
        )
        with self.assertRaises(LLMConnectionError):
            p_zero.generate(LLMRequest(user_prompt="Hi"))
        self.assertEqual(zero_calls[0], 1)

        # 4xx is never retried even with max_retries=2
        four_xx_calls = [0]

        def bad_req(_r: httpx.Request) -> httpx.Response:
            four_xx_calls[0] += 1
            return httpx.Response(400, text="bad prompt")

        p_400 = OllamaProvider(
            LLMConfig(model="llama3.1:8b", max_retries=2),
            transport=_TrackingMockTransport(bad_req),
        )
        with self.assertRaises(LLMResponseError):
            p_400.generate(LLMRequest(user_prompt="Hi"))
        self.assertEqual(four_xx_calls[0], 1)

        # Tag precision: llama3.1:8b must NOT match llama3.1:70b
        p_tag = OllamaProvider(
            LLMConfig(model="llama3.1:8b"),
            transport=_TrackingMockTransport(
                lambda _r: httpx.Response(200, json={"models": [{"name": "llama3.1:70b"}]})
            ),
        )
        h_tag = p_tag.check_health()
        self.assertTrue(h_tag.server_reachable)
        self.assertFalse(h_tag.model_available)

        # Backward-compatible 4-arg LLMResponse construction
        legacy_resp = LLMResponse("raw", "fake", "m1", 2.0)
        self.assertIsNone(legacy_resp.finish_reason)
        self.assertFalse(legacy_resp.truncated)

    def test_payload_with_response_schema_and_think_flag(self) -> None:
        captured: dict[str, object] = {}
        schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["ok"],
            "properties": {"ok": {"type": "boolean"}},
        }

        def handler(request: httpx.Request) -> httpx.Response:
            captured["payload"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={"message": {"role": "assistant", "content": '{"ok": true}'}, "done": True},
            )

        provider = OllamaProvider(
            LLMConfig(model="qwen3.5:4b"),
            transport=_TrackingMockTransport(handler),
        )
        provider.generate(
            LLMRequest(
                user_prompt="Hi",
                response_format="json",
                response_schema=schema,
                think=False,
            )
        )
        payload = captured["payload"]
        assert isinstance(payload, dict)
        self.assertEqual(payload["format"], schema)
        self.assertIs(payload["think"], False)

    def test_payload_omits_think_and_keeps_json_format_when_unset(self) -> None:
        captured: dict[str, object] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["payload"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={"message": {"role": "assistant", "content": '{"ok": true}'}, "done": True},
            )

        provider = OllamaProvider(
            LLMConfig(model="llama3.2:3b"),
            transport=_TrackingMockTransport(handler),
        )
        provider.generate(LLMRequest(user_prompt="Hi"))
        payload = captured["payload"]
        assert isinstance(payload, dict)
        self.assertEqual(
            set(payload.keys()),
            {"model", "messages", "stream", "options", "format"},
        )
        self.assertEqual(payload["format"], "json")
        self.assertNotIn("think", payload)

    def test_request_validation_rejects_bad_schema_and_think(self) -> None:
        with self.assertRaises(ValueError):
            LLMRequest(user_prompt="Hi", response_schema="not-a-mapping")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            LLMRequest(user_prompt="Hi", think="false")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            LLMRequest(user_prompt="Hi", think=0)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
