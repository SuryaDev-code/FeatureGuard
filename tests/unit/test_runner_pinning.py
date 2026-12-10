"""Offline unit tests for the connection-pinning transport proof of concept."""

import ssl
import unittest

import httpcore
import httpx

from featureguard.runner.pinning import PinnedHTTPTransport, PinnedNetworkBackend
from featureguard.safety import ResolvedTarget, TargetURLValidationError


class _RecordingStream(httpcore.NetworkStream):
    """In-memory fake NetworkStream returning a canned HTTP/1.1 response."""

    def __init__(self, payload: bytes) -> None:
        self._buffer = payload
        self._pos = 0
        self.closed = False
        self.tls_calls: list[dict[str, object]] = []

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        if self._pos >= len(self._buffer):
            return b""
        chunk = self._buffer[self._pos : self._pos + max_bytes]
        self._pos += len(chunk)
        return chunk

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.written = getattr(self, "written", b"") + buffer

    def close(self) -> None:
        self.closed = True

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        self.tls_calls.append(
            {
                "ssl_context": ssl_context,
                "server_hostname": server_hostname,
                "check_hostname": ssl_context.check_hostname,
                "verify_mode": ssl_context.verify_mode,
            }
        )
        return self


class _RecordingBackend(httpcore.NetworkBackend):
    """Fake NetworkBackend that records connect_tcp arguments without networking."""

    def __init__(self, response_bytes: bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") -> None:
        self.connect_calls: list[tuple[str, int]] = []
        self.streams: list[_RecordingStream] = []
        self._response_bytes = response_bytes

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object = None,
    ) -> httpcore.NetworkStream:
        self.connect_calls.append((host, port))
        stream = _RecordingStream(self._response_bytes)
        self.streams.append(stream)
        return stream


class TestPinnedNetworkBackendAndTransport(unittest.TestCase):
    """Offline tests verifying IP pinning, TLS SNI, and fail-closed checks."""

    def test_https_connects_to_pinned_ip_with_original_host_and_sni(self) -> None:
        target = ResolvedTarget(
            original_url="https://api.example.com/health",
            scheme="https",
            hostname="api.example.com",
            port=443,
            resolved_ips=("93.184.216.34",),
            selected_ip="93.184.216.34",
            host_header="api.example.com",
        )
        recorder = _RecordingBackend()
        transport = PinnedHTTPTransport(target, inner_backend=recorder)

        with httpx.Client(transport=transport) as client:
            response = client.get("https://api.example.com/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.text, "ok")
        self.assertEqual(recorder.connect_calls, [("93.184.216.34", 443)])

        stream = recorder.streams[0]
        self.assertIn(b"Host: api.example.com\r\n", stream.written)
        self.assertEqual(len(stream.tls_calls), 1)
        tls_call = stream.tls_calls[0]
        self.assertEqual(tls_call["server_hostname"], "api.example.com")
        self.assertTrue(tls_call["check_hostname"])
        self.assertEqual(tls_call["verify_mode"], ssl.CERT_REQUIRED)

    def test_backend_rejects_unexpected_host_or_port_and_unix_sockets(self) -> None:
        target = ResolvedTarget(
            original_url="https://api.example.com",
            scheme="https",
            hostname="api.example.com",
            port=443,
            resolved_ips=("93.184.216.34",),
            selected_ip="93.184.216.34",
            host_header="api.example.com",
        )
        recorder = _RecordingBackend()
        backend = PinnedNetworkBackend(target, inner_backend=recorder)

        with self.assertRaises(TargetURLValidationError):
            backend.connect_tcp("evil.example.com", 443)
        with self.assertRaises(TargetURLValidationError):
            backend.connect_tcp("api.example.com", 8443)
        with self.assertRaises(TargetURLValidationError):
            backend.connect_unix_socket("/var/run/docker.sock")
        self.assertEqual(recorder.connect_calls, [])

    def test_transport_rejects_mismatched_request_origin(self) -> None:
        target = ResolvedTarget(
            original_url="https://api.example.com",
            scheme="https",
            hostname="api.example.com",
            port=443,
            resolved_ips=("93.184.216.34",),
            selected_ip="93.184.216.34",
            host_header="api.example.com",
        )
        recorder = _RecordingBackend()
        transport = PinnedHTTPTransport(target, inner_backend=recorder)

        with httpx.Client(transport=transport) as client:
            with self.assertRaises(TargetURLValidationError):
                client.get("https://other.example.com/health")
        self.assertEqual(recorder.connect_calls, [])

    def test_httpcore_exceptions_mapped_to_httpx_exceptions(self) -> None:
        target = ResolvedTarget(
            original_url="https://api.example.com/health",
            scheme="https",
            hostname="api.example.com",
            port=443,
            resolved_ips=("93.184.216.34",),
            selected_ip="93.184.216.34",
            host_header="api.example.com",
        )
        cases: list[tuple[Exception, type[httpx.TransportError]]] = [
            (httpcore.ConnectTimeout("timed out"), httpx.ConnectTimeout),
            (httpcore.ConnectError("tls failed"), httpx.ConnectError),
            (httpcore.ReadTimeout("read timed out"), httpx.ReadTimeout),
            (httpcore.RemoteProtocolError("bad protocol"), httpx.RemoteProtocolError),
        ]
        for raised_exc, expected_httpx_exc in cases:
            with self.subTest(raised_exc=type(raised_exc).__name__):
                class _FailingBackend(httpcore.NetworkBackend):
                    def __init__(self, exc: Exception) -> None:
                        self._exc = exc

                    def connect_tcp(self, *args: object, **kwargs: object) -> httpcore.NetworkStream:
                        raise self._exc

                transport = PinnedHTTPTransport(target, inner_backend=_FailingBackend(raised_exc))
                with httpx.Client(transport=transport) as client:
                    with self.assertRaises(expected_httpx_exc) as ctx:
                        client.get("https://api.example.com/health")
                self.assertIs(ctx.exception.__cause__, raised_exc)

    def test_close_is_idempotent_and_closes_pool_once(self) -> None:
        target = ResolvedTarget(
            original_url="https://api.example.com/health",
            scheme="https",
            hostname="api.example.com",
            port=443,
            resolved_ips=("93.184.216.34",),
            selected_ip="93.184.216.34",
            host_header="api.example.com",
        )
        transport = PinnedHTTPTransport(target, inner_backend=_RecordingBackend())
        close_calls = 0
        original_pool_close = transport._pool.close

        def _counting_close() -> None:
            nonlocal close_calls
            close_calls += 1
            original_pool_close()

        transport._pool.close = _counting_close  # type: ignore[method-assign]
        with httpx.Client(transport=transport):
            pass
        transport.close()
        self.assertEqual(close_calls, 1)


if __name__ == "__main__":
    unittest.main()
