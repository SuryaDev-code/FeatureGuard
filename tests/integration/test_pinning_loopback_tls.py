"""Controlled local loopback TCP/TLS integration tests for PinnedHTTPTransport."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import httpx

from featureguard.runner.pinning import PinnedHTTPTransport
from featureguard.safety import ResolvedTarget


def _find_openssl() -> str | None:
    found = shutil.which("openssl")
    if found:
        return found
    git_openssl = r"C:\Program Files\Git\usr\bin\openssl.exe"
    if os.path.exists(git_openssl):
        return git_openssl
    return None


def _generate_self_signed_cert(
    openssl_bin: str,
    directory: Path,
    san_hostname: str,
    prefix: str,
) -> tuple[Path, Path]:
    cert_path = directory / f"{prefix}.crt"
    key_path = directory / f"{prefix}.key"
    cfg_path = directory / f"{prefix}.cnf"
    cfg_path.write_text(
        "\n".join(
            [
                "[req]",
                "distinguished_name = dn",
                "x509_extensions = v3_req",
                "prompt = no",
                "[dn]",
                f"CN = {san_hostname}",
                "[v3_req]",
                f"subjectAltName = DNS:{san_hostname}",
            ]
        ),
        encoding="utf-8",
    )
    subprocess.run(
        [
            openssl_bin,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-config",
            str(cfg_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return cert_path, key_path


class _RecordingTLSHandler(BaseHTTPRequestHandler):
    """HTTP handler that records client IP and Host header without noisy stderr logs."""

    recorded_requests: list[dict[str, str | None]] = []

    def do_GET(self) -> None:  # noqa: N802
        self.__class__.recorded_requests.append(
            {
                "client_ip": self.client_address[0],
                "host_header": self.headers.get("Host"),
                "path": self.path,
            }
        )
        body = b"pong"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class TestPinnedTransportLoopbackTLS(unittest.TestCase):
    """Real loopback TCP/TLS verification for PinnedHTTPTransport."""

    def _run_with_server(
        self,
        cert_path: Path,
        key_path: Path,
        target_hostname: str,
    ) -> tuple[httpx.Response, list[dict[str, str | None]], int]:
        class _Handler(_RecordingTLSHandler):
            recorded_requests: list[dict[str, str | None]] = []

        server = HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = server_ctx.wrap_socket(server.socket, server_side=True)

        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client_ctx = ssl.create_default_context(cafile=str(cert_path))
            target = ResolvedTarget(
                original_url=f"https://{target_hostname}:{port}/ping",
                scheme="https",
                hostname=target_hostname,
                port=port,
                resolved_ips=("127.0.0.1",),
                selected_ip="127.0.0.1",
                host_header=f"{target_hostname}:{port}",
            )
            transport = PinnedHTTPTransport(target, ssl_context=client_ctx)
            real_getaddrinfo = socket.getaddrinfo

            def _guarded_getaddrinfo(
                host: object, *args: object, **kwargs: object
            ) -> list[object]:
                if host == target_hostname:
                    raise AssertionError(
                        f"DNS resolution must not be called for {target_hostname!r}"
                    )
                return real_getaddrinfo(host, *args, **kwargs)  # type: ignore[arg-type]

            with patch("socket.getaddrinfo", side_effect=_guarded_getaddrinfo) as spy:
                with httpx.Client(transport=transport) as client:
                    response = client.get(f"https://{target_hostname}:{port}/ping")
            for call in spy.call_args_list:
                self.assertEqual(call.args[0], "127.0.0.1")
            return response, _Handler.recorded_requests, port
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)

    def test_pinned_loopback_tls_preserves_host_and_verifies_hostname(self) -> None:
        openssl_bin = _find_openssl()
        if openssl_bin is None:
            self.skipTest("OpenSSL binary not available for generating temporary test certs.")

        with tempfile.TemporaryDirectory() as tmp:
            cert_path, key_path = _generate_self_signed_cert(
                openssl_bin, Path(tmp), "featureguard.test", "valid"
            )
            response, recorded, port = self._run_with_server(
                cert_path, key_path, "featureguard.test"
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.text, "pong")
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["client_ip"], "127.0.0.1")
        self.assertEqual(recorded[0]["host_header"], f"featureguard.test:{port}")
        self.assertEqual(recorded[0]["path"], "/ping")

    def test_mismatched_certificate_hostname_is_rejected(self) -> None:
        openssl_bin = _find_openssl()
        if openssl_bin is None:
            self.skipTest("OpenSSL binary not available for generating temporary test certs.")

        with tempfile.TemporaryDirectory() as tmp:
            cert_path, key_path = _generate_self_signed_cert(
                openssl_bin, Path(tmp), "wrong.example.test", "wrong"
            )
            with self.assertRaises(httpx.ConnectError) as ctx:
                self._run_with_server(cert_path, key_path, "featureguard.test")
            self.assertIn("Hostname mismatch", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
