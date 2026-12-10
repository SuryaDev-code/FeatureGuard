"""Offline unit tests for the deterministic HTTP sequence executor."""

import unittest

import httpx

from featureguard.models import TestSequence, TestStep
from featureguard.runner.config import RunnerLimits
from featureguard.runner.executor import redact_headers, run_sequence


class _TrackingMockTransport(httpx.MockTransport):
    """MockTransport that tracks close() calls."""

    def __init__(self, handler: object) -> None:
        super().__init__(handler)  # type: ignore[arg-type]
        self.closed = False

    def close(self) -> None:
        self.closed = True
        super().close()


class TestRunSequenceUnit(unittest.TestCase):
    """Offline unit tests for run_sequence."""

    def test_supported_methods_and_sequential_variable_reuse(self) -> None:
        seen_requests: list[tuple[str, str, bytes]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_requests.append((request.method, str(request.url), request.content))
            if request.method == "POST":
                return httpx.Response(201, json={"data": {"id": 42}})
            if request.method == "PUT":
                return httpx.Response(200, json={"updated": True})
            if request.method == "PATCH":
                return httpx.Response(200, json={"patched": True})
            if request.method == "DELETE":
                return httpx.Response(204)
            return httpx.Response(200, json={"id": 42})

        transport = _TrackingMockTransport(handler)
        seq = TestSequence(
            sequence_id="seq-crud",
            name="Full method coverage",
            steps=[
                TestStep(
                    step_id="s1",
                    method="POST",
                    path="/items",
                    body={"name": "widget", "count": 2},
                    extract_vars={"item_id": "data.id"},
                    expected_status=201,
                ),
                TestStep(step_id="s2", method="GET", path="/items/{{item_id}}", expected_status=200),
                TestStep(step_id="s3", method="PUT", path="/items/{{item_id}}", body={"name": "v2"}, expected_status=200),
                TestStep(step_id="s4", method="PATCH", path="/items/{{item_id}}", body={"active": True}, expected_status=200),
                TestStep(step_id="s5", method="DELETE", path="/items/{{item_id}}", expected_status=204),
            ],
        )

        trace = run_sequence("http://127.0.0.1:8000", seq, transport=transport)

        self.assertFalse(trace.aborted)
        self.assertIsNone(trace.abort_reason)
        self.assertEqual(len(trace.observations), 5)
        self.assertTrue(all(obs.status_matched for obs in trace.observations))
        self.assertEqual(trace.observations[0].extracted_vars, {"item_id": 42})
        self.assertEqual([m for m, _, _ in seen_requests], ["POST", "GET", "PUT", "PATCH", "DELETE"])
        self.assertEqual(seen_requests[1][1], "http://127.0.0.1:8000/items/42")
        self.assertTrue(transport.closed)

    def test_unsupported_method_aborts(self) -> None:
        transport = _TrackingMockTransport(lambda _r: httpx.Response(200))
        seq = TestSequence(
            sequence_id="seq-bad-method",
            name="Bad method",
            steps=[TestStep(step_id="s1", method="TRACE", path="/")],
        )
        trace = run_sequence("http://127.0.0.1:8000", seq, transport=transport)
        self.assertTrue(trace.aborted)
        self.assertIn("Unsupported HTTP method", trace.abort_reason or "")
        self.assertEqual(len(trace.observations), 1)
        self.assertIsNone(trace.observations[0].status_matched)
        self.assertTrue(transport.closed)

    def test_unexpected_status_continues_sequence(self) -> None:
        transport = _TrackingMockTransport(
            lambda r: httpx.Response(500, json={"err": "boom"})
            if r.url.path == "/first"
            else httpx.Response(200, json={"ok": True})
        )
        seq = TestSequence(
            sequence_id="seq-mismatch",
            name="Mismatch continues",
            steps=[
                TestStep(step_id="s1", method="GET", path="/first", expected_status=200),
                TestStep(step_id="s2", method="GET", path="/second", expected_status=200),
            ],
        )
        trace = run_sequence("http://127.0.0.1:8000", seq, transport=transport)
        self.assertFalse(trace.aborted)
        self.assertEqual(len(trace.observations), 2)
        self.assertFalse(trace.observations[0].status_matched)
        self.assertEqual(trace.observations[0].status_code, 500)
        self.assertTrue(trace.observations[1].status_matched)

    def test_missing_variable_and_extraction_failure_abort(self) -> None:
        transport = _TrackingMockTransport(lambda _r: httpx.Response(200, json={"other": 1}))
        seq_missing = TestSequence(
            sequence_id="seq-missing",
            name="Missing var",
            steps=[TestStep(step_id="s1", method="GET", path="/items/{{unknown_id}}")],
        )
        trace_missing = run_sequence("http://127.0.0.1:8000", seq_missing, transport=transport)
        self.assertTrue(trace_missing.aborted)
        self.assertIn("unknown_id", trace_missing.abort_reason or "")
        self.assertIsNone(trace_missing.observations[0].status_matched)

        seq_extract = TestSequence(
            sequence_id="seq-extract-fail",
            name="Extract fail",
            steps=[
                TestStep(
                    step_id="s1",
                    method="GET",
                    path="/items",
                    extract_vars={"item_id": "data.id"},
                ),
                TestStep(step_id="s2", method="GET", path="/items/1"),
            ],
        )
        trace_extract = run_sequence("http://127.0.0.1:8000", seq_extract, transport=transport)
        self.assertTrue(trace_extract.aborted)
        self.assertEqual(len(trace_extract.observations), 1)
        self.assertTrue(trace_extract.observations[0].status_matched)

    def test_invalid_step_paths_rejected(self) -> None:
        bad_paths = [
            "http://evil.com/steal",
            "https://127.0.0.1:8000/other",
            "//evil.com/steal",
            "/items/../secret",
            "/items/%2e%2e/secret",
            "/items/%2E%2E/secret",
            "/items/.%2e/secret",
            "/items/..%2fsecret",
            "/items/%5csecret",
            "/items/%00secret",
            "/items\\secret",
            "/items\x00",
        ]
        for bad_path in bad_paths:
            with self.subTest(bad_path=bad_path):
                transport = _TrackingMockTransport(lambda _r: httpx.Response(200))
                seq = TestSequence(
                    sequence_id="seq-bad-path",
                    name="Bad path",
                    steps=[TestStep(step_id="s1", method="GET", path=bad_path)],
                )
                trace = run_sequence("http://127.0.0.1:8000", seq, transport=transport)
                self.assertTrue(trace.aborted)
                self.assertIsNone(trace.observations[0].status_matched)
                self.assertTrue(transport.closed)

    def test_redirect_is_not_followed(self) -> None:
        called_paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            called_paths.append(request.url.path)
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

        transport = _TrackingMockTransport(handler)
        seq = TestSequence(
            sequence_id="seq-redir",
            name="Redirect",
            steps=[TestStep(step_id="s1", method="GET", path="/go", expected_status=302)],
        )
        trace = run_sequence("http://127.0.0.1:8000", seq, transport=transport)
        self.assertFalse(trace.aborted)
        self.assertEqual(called_paths, ["/go"])
        self.assertEqual(trace.observations[0].status_code, 302)
        self.assertTrue(trace.observations[0].status_matched)

    def test_request_timeout_and_total_timeout_abort(self) -> None:
        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out", request=request)

        trace_req = run_sequence(
            "http://127.0.0.1:8000",
            TestSequence("seq-t1", "Req timeout", [TestStep("s1", "GET", "/slow")]),
            transport=_TrackingMockTransport(timeout_handler),
        )
        self.assertTrue(trace_req.aborted)
        self.assertIsNone(trace_req.observations[0].status_matched)

        ticks = iter([0.0, 0.0, 0.0, 1.0, 100.0])
        trace_total = run_sequence(
            "http://127.0.0.1:8000",
            TestSequence(
                "seq-t2",
                "Total timeout",
                [TestStep("s1", "GET", "/a"), TestStep("s2", "GET", "/b")],
            ),
            limits=RunnerLimits(request_timeout_s=5.0, total_timeout_s=10.0),
            transport=_TrackingMockTransport(lambda _r: httpx.Response(200)),
            clock=lambda: next(ticks),
        )
        self.assertTrue(trace_total.aborted)
        self.assertIn("Total sequence timeout", trace_total.abort_reason or "")
        self.assertEqual(len(trace_total.observations), 2)
        self.assertIsNone(trace_total.observations[1].status_matched)

    def test_response_body_limit_and_max_steps_enforced(self) -> None:
        oversized = _TrackingMockTransport(lambda _r: httpx.Response(200, content=b"x" * 200))
        trace_size = run_sequence(
            "http://127.0.0.1:8000",
            TestSequence("seq-big", "Big", [TestStep("s1", "GET", "/big")]),
            limits=RunnerLimits(max_response_bytes=100),
            transport=oversized,
        )
        self.assertTrue(trace_size.aborted)
        self.assertIn("max_response_bytes", trace_size.abort_reason or "")
        self.assertIsNone(trace_size.observations[0].status_matched)

        trace_steps = run_sequence(
            "http://127.0.0.1:8000",
            TestSequence(
                "seq-steps",
                "Too many",
                [TestStep("s1", "GET", "/a"), TestStep("s2", "GET", "/b")],
            ),
            limits=RunnerLimits(max_steps_per_sequence=1),
            transport=_TrackingMockTransport(lambda _r: httpx.Response(200)),
        )
        self.assertTrue(trace_steps.aborted)
        self.assertEqual(trace_steps.observations, [])

    def test_sensitive_headers_redacted(self) -> None:
        headers = {
            "Authorization": "Bearer secret-jwt",
            "proxy-authorization": "Basic abc",
            "Cookie": "session=xyz",
            "X-API-Key": "key-123",
            "X-Custom-Token": "tok-999",
            "Content-Type": "application/json",
        }
        masked = redact_headers(headers)
        self.assertEqual(masked["Authorization"], "<REDACTED>")
        self.assertEqual(masked["proxy-authorization"], "<REDACTED>")
        self.assertEqual(masked["Cookie"], "<REDACTED>")
        self.assertEqual(masked["X-API-Key"], "<REDACTED>")
        self.assertEqual(masked["X-Custom-Token"], "<REDACTED>")
        self.assertEqual(masked["Content-Type"], "application/json")

        transport = _TrackingMockTransport(lambda _r: httpx.Response(200))
        trace = run_sequence(
            "http://127.0.0.1:8000",
            TestSequence("seq-redact", "Redact", [TestStep("s1", "GET", "/me", headers=headers)]),
            transport=transport,
        )
        summary = trace.observations[0].request_summary
        for secret in ("secret-jwt", "Basic abc", "session=xyz", "key-123", "tok-999"):
            self.assertNotIn(secret, summary)
        self.assertIn("<REDACTED>", summary)

    def test_target_url_and_dns_failures_abort_without_requests(self) -> None:
        trace_url = run_sequence(
            "http://169.254.169.254/latest/meta-data/",
            TestSequence("seq-bad-url", "Bad URL", [TestStep("s1", "GET", "/")]),
        )
        self.assertTrue(trace_url.aborted)
        self.assertEqual(trace_url.observations, [])

        trace_dns = run_sequence(
            "https://api.example.com",
            TestSequence("seq-bad-dns", "Bad DNS", [TestStep("s1", "GET", "/")]),
            resolver=lambda _h, _p: ["10.0.0.1"],
            allow_private_network=False,
        )
        self.assertTrue(trace_dns.aborted)
        self.assertEqual(trace_dns.observations, [])

    def test_total_deadline_aborts_during_response_streaming(self) -> None:
        class _ChunkedStream(httpx.SyncByteStream):
            def __iter__(self):
                yield b"part1"
                yield b"part2"

        transport = _TrackingMockTransport(
            lambda _r: httpx.Response(200, stream=_ChunkedStream())
        )
        ticks = iter([0.0, 0.0, 0.0, 100.0, 100.0])
        trace = run_sequence(
            "http://127.0.0.1:8000",
            TestSequence("seq-stream-dl", "Stream deadline", [TestStep("s1", "GET", "/stream")]),
            limits=RunnerLimits(request_timeout_s=5.0, total_timeout_s=10.0),
            transport=transport,
            clock=lambda: next(ticks),
        )
        self.assertTrue(trace.aborted)
        self.assertIn("Total sequence timeout", trace.abort_reason or "")
        self.assertIsNone(trace.observations[0].status_matched)
        self.assertTrue(transport.closed)

    def test_unexpected_programming_error_not_swallowed(self) -> None:
        def buggy_handler(_r: httpx.Request) -> httpx.Response:
            raise RuntimeError("unexpected bug")

        transport = _TrackingMockTransport(buggy_handler)
        with self.assertRaises(RuntimeError):
            run_sequence(
                "http://127.0.0.1:8000",
                TestSequence("seq-bug", "Bug", [TestStep("s1", "GET", "/")]),
                transport=transport,
            )
        self.assertTrue(transport.closed)

    def test_sensitive_token_extracted_reused_and_redacted_everywhere(self) -> None:
        secret_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.supersecret"
        refresh_secret = "refresh-secret-999"
        cookie_secret = "session=secret-cookie-val; HttpOnly"
        seen_auth_headers: list[str | None] = []
        seen_paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_auth_headers.append(request.headers.get("Authorization"))
            seen_paths.append(str(request.url))
            if request.url.path == "/login":
                return httpx.Response(
                    200,
                    headers={"Set-Cookie": cookie_secret},
                    json={
                        "access_token": secret_token,
                        "refresh_token": refresh_secret,
                        "token_type": "bearer",
                        "user": {"id": 77, "role": "tester"},
                    },
                )
            if request.url.path == "/me":
                return httpx.Response(200, json={"user_id": 77, "status": "verified"})
            raise httpx.ConnectError(
                f"failed calling {request.url}", request=request
            )

        seq = TestSequence(
            sequence_id="seq-auth-flow",
            name="Login, reuse token, and fail safely",
            steps=[
                TestStep(
                    step_id="login",
                    method="POST",
                    path="/login",
                    extract_vars={
                        # Innocent variable name pointing to sensitive JSON field
                        "v": "access_token",
                        # Innocent variable name pointing to sensitive Set-Cookie header
                        "c": "header:Set-Cookie",
                        # Non-sensitive variable must remain visible
                        "user_id": "user.id",
                    },
                    expected_status=200,
                ),
                TestStep(
                    step_id="me",
                    method="GET",
                    path="/me",
                    headers={"Authorization": "Bearer {{v}}", "Cookie": "{{c}}"},
                    expected_status=200,
                ),
                TestStep(
                    step_id="fail_step",
                    method="GET",
                    path="/fail?t={{v}}",
                    expected_status=200,
                ),
            ],
        )

        trace = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=_TrackingMockTransport(handler),
        )

        # Runtime substitution worked end-to-end
        self.assertEqual(seen_auth_headers[1], f"Bearer {secret_token}")
        self.assertTrue(trace.aborted)
        self.assertEqual(len(trace.observations), 3)
        self.assertTrue(trace.observations[0].status_matched)
        self.assertTrue(trace.observations[1].status_matched)

        # Non-sensitive extracted variable and body structure remain useful for Oracle
        self.assertEqual(trace.observations[0].extracted_vars["user_id"], 77)
        self.assertEqual(trace.observations[0].extracted_vars["v"], "<REDACTED>")
        self.assertEqual(trace.observations[0].extracted_vars["c"], "<REDACTED>")
        self.assertEqual(
            trace.observations[0].response_body,
            {
                "access_token": "<REDACTED>",
                "refresh_token": "<REDACTED>",
                "token_type": "bearer",
                "user": {"id": 77, "role": "tester"},
            },
        )

        # No secret appears anywhere in the returned ExecutionTrace
        serialized = repr(trace)
        for secret in (secret_token, refresh_secret, cookie_secret):
            self.assertNotIn(secret, serialized)

    def test_known_secrets_masked_in_ordinary_json_lists_and_raw_text(self) -> None:
        secret = "actual-secret-token-xyz"
        seen_auth: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_auth.append(request.headers.get("Authorization"))
            if request.url.path == "/login":
                return httpx.Response(
                    200,
                    json={
                        "access_token": secret,
                        "message": "Authentication successful",
                        "debug": f"Bearer {secret}",
                        "nested": {"items": [f"prefix-{secret}-suffix", "safe-item"]},
                        "user_id": 101,
                    },
                )
            if request.url.path == "/plain":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/plain"},
                    content=f"Echoing token {secret} for user 101".encode("utf-8"),
                )
            return httpx.Response(200, json={"ok": True})

        seq = TestSequence(
            sequence_id="seq-body-mask",
            name="Mask secrets in ordinary fields and text",
            steps=[
                TestStep(
                    step_id="s1",
                    method="POST",
                    path="/login",
                    extract_vars={"tok": "access_token", "uid": "user_id"},
                    expected_status=200,
                ),
                TestStep(
                    step_id="s2",
                    method="GET",
                    path="/plain",
                    headers={"Authorization": "Bearer {{tok}}"},
                    expected_status=200,
                ),
            ],
        )

        trace = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=_TrackingMockTransport(handler),
        )

        self.assertEqual(seen_auth[1], f"Bearer {secret}")
        self.assertEqual(
            trace.observations[0].response_body,
            {
                "access_token": "<REDACTED>",
                "message": "Authentication successful",
                "debug": "Bearer <REDACTED>",
                "nested": {"items": ["prefix-<REDACTED>-suffix", "safe-item"]},
                "user_id": 101,
            },
        )
        self.assertEqual(trace.observations[0].extracted_vars, {"tok": "<REDACTED>", "uid": 101})
        self.assertEqual(
            trace.observations[1].response_body,
            "Echoing token <REDACTED> for user 101",
        )
        self.assertNotIn(secret, repr(trace))

    def test_short_secret_redacted_in_vars_and_url_without_corrupting_prose(self) -> None:
        seen_paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_paths.append(str(request.url))
            return httpx.Response(
                200,
                json={"secret": "7", "status": "ok", "message": "7 items ok", "count": 7},
            )

        seq = TestSequence(
            sequence_id="seq-short",
            name="Short secret handling",
            steps=[
                TestStep(
                    step_id="s1",
                    method="GET",
                    path="/pin",
                    extract_vars={"pin": "secret"},
                    expected_status=200,
                ),
                TestStep(
                    step_id="s2",
                    method="GET",
                    path="/verify/{{pin}}?code={{pin}}",
                    expected_status=200,
                ),
            ],
        )

        trace = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=_TrackingMockTransport(handler),
        )

        # Runtime still receives the real short secret
        self.assertEqual(seen_paths[1], "http://127.0.0.1:8000/verify/7?code=7")
        # Extracted var, sensitive key, and URL path/query segments are redacted
        self.assertEqual(trace.observations[0].extracted_vars["pin"], "<REDACTED>")
        self.assertEqual(trace.observations[0].response_body["secret"], "<REDACTED>")
        self.assertEqual(trace.observations[1].request_summary, "GET /verify/<REDACTED>?code=<REDACTED>")
        # Ordinary prose and numeric fields are not corrupted
        self.assertEqual(trace.observations[0].response_body["message"], "7 items ok")
        self.assertEqual(trace.observations[0].response_body["count"], 7)

    def test_short_secret_masked_in_transport_exception_and_abort_reason(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/pin":
                return httpx.Response(200, json={"secret": "ok"})
            raise httpx.ConnectError(
                f"Failed to connect to '{request.url}' for user 1", request=request
            )

        seq = TestSequence(
            sequence_id="seq-short-err",
            name="Short secret in exception URL",
            steps=[
                TestStep(
                    step_id="s1",
                    method="GET",
                    path="/pin",
                    extract_vars={"pin": "secret"},
                    expected_status=200,
                ),
                TestStep(
                    step_id="s2",
                    method="GET",
                    path="/verify/ok?code={{pin}}",
                    expected_status=200,
                ),
            ],
        )

        trace = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=_TrackingMockTransport(handler),
        )

        self.assertTrue(trace.aborted)
        self.assertNotIn("/ok", trace.abort_reason or "")
        self.assertNotIn("=ok", trace.abort_reason or "")
        self.assertIn("<REDACTED>", trace.abort_reason or "")
        self.assertEqual(trace.observations[1].error, trace.abort_reason)

    def test_regex_metacharacters_in_secrets_are_escaped_safely(self) -> None:
        short_regex_secret = "a.b"
        long_regex_secret = "(a+b).*$[0]"

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/secrets":
                return httpx.Response(
                    200,
                    json={
                        "token": long_regex_secret,
                        "secret": short_regex_secret,
                        "other": "axb should stay intact",
                    },
                )
            return httpx.Response(200, json={"ok": True})

        seq = TestSequence(
            sequence_id="seq-regex",
            name="Regex metacharacters",
            steps=[
                TestStep(
                    step_id="s1",
                    method="GET",
                    path="/secrets",
                    extract_vars={"t": "token", "s": "secret"},
                    expected_status=200,
                ),
                TestStep(
                    step_id="s2",
                    method="GET",
                    path="/check/{{s}}",
                    expected_status=200,
                ),
            ],
        )

        trace = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=_TrackingMockTransport(handler),
        )

        self.assertFalse(trace.aborted)
        # Short secret "a.b" was escaped so it did NOT match "axb"
        self.assertEqual(
            trace.observations[0].response_body["other"],
            "axb should stay intact",
        )
        self.assertEqual(trace.observations[1].request_summary, "GET /check/<REDACTED>")
        self.assertNotIn(long_regex_secret, repr(trace))
        self.assertNotIn(short_regex_secret, repr(trace))


if __name__ == "__main__":
    unittest.main()
