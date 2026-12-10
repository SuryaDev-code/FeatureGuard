"""Controlled local loopback REST server integration tests for run_sequence."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
import threading
import unittest

from featureguard.models import TestSequence, TestStep
from featureguard.runner.config import RunnerLimits
from featureguard.runner.executor import run_sequence


class _StatefulSampleRESTServer:
    """In-process loopback HTTP server simulating a stateful Python REST app."""

    def __init__(self) -> None:
        items: dict[str, dict[str, object]] = {}
        next_id = [1]

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/health":
                    self._send_json(200, {"status": "ok"})
                elif self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path == "/oversized":
                    payload = b"A" * 4096
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                elif self.path == "/protected":
                    auth = self.headers.get("Authorization")
                    if auth == "Bearer live-loopback-secret-token":
                        self._send_json(
                            200,
                            {
                                "authorized": True,
                                "user_id": "u-9",
                                "debug": "Verified live-loopback-secret-token",
                            },
                        )
                    else:
                        self._send_json(401, {"detail": "Unauthorized"})
                elif self.path.startswith("/items/"):
                    item_id = self.path.split("/", 2)[2]
                    if item_id in items:
                        self._send_json(200, items[item_id])
                    else:
                        self._send_json(404, {"detail": "Not found"})
                else:
                    self._send_json(404, {"detail": "Unknown route"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                if self.path == "/login":
                    self._send_json(
                        200,
                        {
                            "access_token": "live-loopback-secret-token",
                            "token_type": "bearer",
                            "user": {"id": "u-9"},
                        },
                    )
                elif self.path == "/items":
                    body = json.loads(raw.decode("utf-8"))
                    item_id = str(next_id[0])
                    next_id[0] += 1
                    record = {"id": item_id, "name": body.get("name")}
                    items[item_id] = record
                    self._send_json(201, {"data": record})
                else:
                    self._send_json(404, {"detail": "Unknown route"})

            def _send_json(self, status: int, payload: object) -> None:
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format: str, *args: object) -> None:
                return

        self._server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_StatefulSampleRESTServer":
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5.0)


class TestRunnerSampleAppIntegration(unittest.TestCase):
    """End-to-end loopback REST integration tests for run_sequence."""

    def test_get_post_and_create_extract_retrieve_sequence(self) -> None:
        with _StatefulSampleRESTServer() as srv:
            seq = TestSequence(
                sequence_id="int-crud",
                name="Health, create, and retrieve",
                steps=[
                    TestStep(step_id="s1", method="GET", path="/health", expected_status=200),
                    TestStep(
                        step_id="s2",
                        method="POST",
                        path="/items",
                        body={"name": "sensor"},
                        extract_vars={"created_id": "data.id"},
                        expected_status=201,
                    ),
                    TestStep(
                        step_id="s3",
                        method="GET",
                        path="/items/{{created_id}}",
                        expected_status=200,
                    ),
                ],
            )
            trace = run_sequence(srv.base_url, seq)

        self.assertFalse(trace.aborted)
        self.assertEqual(len(trace.observations), 3)
        self.assertTrue(all(o.status_matched for o in trace.observations))
        self.assertEqual(trace.observations[1].extracted_vars, {"created_id": "1"})
        self.assertEqual(trace.observations[2].response_body, {"id": "1", "name": "sensor"})

    def test_status_mismatch_and_redirect_not_followed(self) -> None:
        with _StatefulSampleRESTServer() as srv:
            seq = TestSequence(
                sequence_id="int-mismatch-redir",
                name="Status mismatch and redirect",
                steps=[
                    TestStep(step_id="s1", method="GET", path="/items/999", expected_status=200),
                    TestStep(step_id="s2", method="GET", path="/redirect", expected_status=302),
                ],
            )
            trace = run_sequence(srv.base_url, seq)

        self.assertFalse(trace.aborted)
        self.assertEqual(len(trace.observations), 2)
        self.assertEqual(trace.observations[0].status_code, 404)
        self.assertFalse(trace.observations[0].status_matched)
        self.assertEqual(trace.observations[1].status_code, 302)
        self.assertTrue(trace.observations[1].status_matched)

    def test_oversized_response_aborts_sequence(self) -> None:
        with _StatefulSampleRESTServer() as srv:
            seq = TestSequence(
                sequence_id="int-oversized",
                name="Oversized response",
                steps=[
                    TestStep(step_id="s1", method="GET", path="/oversized", expected_status=200),
                    TestStep(step_id="s2", method="GET", path="/health", expected_status=200),
                ],
            )
            trace = run_sequence(
                srv.base_url,
                seq,
                limits=RunnerLimits(max_response_bytes=512),
            )

        self.assertTrue(trace.aborted)
        self.assertEqual(len(trace.observations), 1)
        self.assertIsNone(trace.observations[0].status_matched)
        self.assertIn("max_response_bytes", trace.abort_reason or "")

    def test_connection_failure_aborts_sequence(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]

        seq = TestSequence(
            sequence_id="int-conn-fail",
            name="Connection failure",
            steps=[
                TestStep(step_id="s1", method="GET", path="/health", expected_status=200),
                TestStep(step_id="s2", method="GET", path="/items", expected_status=200),
            ],
        )
        trace = run_sequence(
            f"http://127.0.0.1:{closed_port}",
            seq,
            limits=RunnerLimits(request_timeout_s=2.0, total_timeout_s=5.0),
        )
        self.assertTrue(trace.aborted)
        self.assertEqual(len(trace.observations), 1)
        self.assertIsNone(trace.observations[0].status_matched)
        self.assertIsNotNone(trace.abort_reason)

    def test_authenticated_token_flow_works_without_leaking_secret(self) -> None:
        with _StatefulSampleRESTServer() as srv:
            seq = TestSequence(
                sequence_id="int-auth",
                name="Login and access protected endpoint",
                steps=[
                    TestStep(
                        step_id="s1",
                        method="POST",
                        path="/login",
                        body={"username": "alice"},
                        extract_vars={"auth": "access_token", "uid": "user.id"},
                        expected_status=200,
                    ),
                    TestStep(
                        step_id="s2",
                        method="GET",
                        path="/protected",
                        headers={"Authorization": "Bearer {{auth}}"},
                        expected_status=200,
                    ),
                ],
            )
            trace = run_sequence(srv.base_url, seq)

        self.assertFalse(trace.aborted)
        self.assertEqual(len(trace.observations), 2)
        self.assertTrue(all(o.status_matched for o in trace.observations))
        self.assertEqual(trace.observations[0].extracted_vars["uid"], "u-9")
        self.assertEqual(trace.observations[0].extracted_vars["auth"], "<REDACTED>")
        self.assertEqual(
            trace.observations[1].response_body,
            {"authorized": True, "user_id": "u-9", "debug": "Verified <REDACTED>"},
        )
        self.assertNotIn("live-loopback-secret-token", repr(trace))


if __name__ == "__main__":
    unittest.main()
