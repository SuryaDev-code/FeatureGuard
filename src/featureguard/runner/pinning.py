"""Connection-pinning transport proof of concept using HTTPX and httpcore.

This module demonstrates how a pre-validated ``ResolvedTarget`` can be pinned
at the ``httpcore.NetworkBackend`` layer so that:
- TCP connections are opened directly to ``target.selected_ip``.
- The original hostname is preserved on the ``httpx.Request`` / ``httpcore.Origin``
  for the HTTP ``Host`` header, TLS SNI, and TLS certificate verification.
- Unexpected hostnames, ports, or Unix sockets fail closed without DNS fallback.
"""

from collections.abc import Iterator
from contextlib import contextmanager
import ssl
from typing import Any

import httpcore
import httpx

from featureguard.safety import ResolvedTarget, TargetURLValidationError


_HTTPCORE_EXCEPTION_MAP: tuple[tuple[type[Exception], type[httpx.TransportError]], ...] = (
    (httpcore.ConnectTimeout, httpx.ConnectTimeout),
    (httpcore.ReadTimeout, httpx.ReadTimeout),
    (httpcore.WriteTimeout, httpx.WriteTimeout),
    (httpcore.PoolTimeout, httpx.PoolTimeout),
    (httpcore.ConnectError, httpx.ConnectError),
    (httpcore.ReadError, httpx.ReadError),
    (httpcore.WriteError, httpx.WriteError),
    (httpcore.ProxyError, httpx.ProxyError),
    (httpcore.LocalProtocolError, httpx.LocalProtocolError),
    (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
    (httpcore.TimeoutException, httpx.TimeoutException),
    (httpcore.NetworkError, httpx.NetworkError),
    (httpcore.ProtocolError, httpx.ProtocolError),
)


@contextmanager
def _map_httpcore_exceptions(request: httpx.Request | None = None) -> Iterator[None]:
    """Translate public httpcore transport exceptions to HTTPX equivalents."""
    try:
        yield
    except TargetURLValidationError:
        raise
    except Exception as exc:
        for core_exc, httpx_exc in _HTTPCORE_EXCEPTION_MAP:
            if isinstance(exc, core_exc):
                raise httpx_exc(str(exc), request=request) from exc
        raise


class _HttpcoreResponseStream(httpx.SyncByteStream):
    """Adapts an httpcore response stream to httpx.SyncByteStream."""

    def __init__(
        self,
        core_response: httpcore.Response,
        request: httpx.Request,
    ) -> None:
        self._core_response = core_response
        self._request = request

    def __iter__(self) -> Iterator[bytes]:
        with _map_httpcore_exceptions(self._request):
            for chunk in self._core_response.stream:  # type: ignore[union-attr]
                yield chunk

    def close(self) -> None:
        with _map_httpcore_exceptions(self._request):
            self._core_response.close()


class PinnedNetworkBackend(httpcore.NetworkBackend):
    """httpcore NetworkBackend that connects only to a pre-validated IP."""

    def __init__(
        self,
        target: ResolvedTarget,
        inner_backend: httpcore.NetworkBackend | None = None,
    ) -> None:
        self._target = target
        self._inner_backend = inner_backend or httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        raw_host = host.lower()
        normalized_host = raw_host[:-1] if raw_host.endswith(".") else raw_host
        if normalized_host != self._target.hostname or port != self._target.port:
            raise TargetURLValidationError(
                f"Blocked unexpected connection target {host!r}:{port}; "
                f"expected {self._target.hostname!r}:{self._target.port}."
            )

        return self._inner_backend.connect_tcp(
            host=self._target.selected_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        raise TargetURLValidationError(
            "Unix domain socket connections are not permitted by PinnedNetworkBackend."
        )

    def sleep(self, seconds: float) -> None:
        self._inner_backend.sleep(seconds)


class PinnedHTTPTransport(httpx.BaseTransport):
    """httpx.BaseTransport backed by httpcore.ConnectionPool with IP pinning."""

    def __init__(
        self,
        target: ResolvedTarget,
        *,
        inner_backend: httpcore.NetworkBackend | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._target = target
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._backend = PinnedNetworkBackend(target, inner_backend=inner_backend)
        self._pool = httpcore.ConnectionPool(
            ssl_context=self._ssl_context,
            http1=True,
            http2=False,
            network_backend=self._backend,
        )
        self._closed = False

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        req_scheme = request.url.scheme.lower()
        raw_host = request.url.host.lower()
        req_host = raw_host[:-1] if raw_host.endswith(".") else raw_host
        req_port = (
            request.url.port
            if request.url.port is not None
            else (443 if req_scheme == "https" else 80)
        )
        if (
            req_scheme != self._target.scheme
            or req_host != self._target.hostname
            or req_port != self._target.port
        ):
            raise TargetURLValidationError(
                f"Blocked request to {request.url!s}; "
                f"transport is pinned to {self._target.scheme}://{self._target.hostname}:{self._target.port}."
            )

        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        with _map_httpcore_exceptions(request):
            core_response = self._pool.handle_request(core_request)
        return httpx.Response(
            status_code=core_response.status,
            headers=core_response.headers,
            stream=_HttpcoreResponseStream(core_response, request),
            extensions=core_response.extensions,
        )

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._pool.close()
