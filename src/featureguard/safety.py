"""Target URL, IP classification, and DNS resolution safety layer for FeatureGuard.

Note:
    This module provides syntactic URL validation, deterministic IP-range
    classification, and pre-connection DNS resolution validation.
    Socket-level connection pinning for ``httpx`` is not implemented here because
    ``httpx.HTTPTransport`` (0.29.0) does not expose a public ``network_backend``
    parameter; see the runner design for transport-level pinning options.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
import ipaddress
import re
import socket
from urllib.parse import urlsplit


_ALLOWED_SCHEMES = frozenset({"http", "https"})

_METADATA_HOSTNAMES = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)

_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)

_ALLOWED_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(?:[0-9]+|0x[0-9a-f]+)$")

DNSResolver = Callable[[str, int], Iterable[str]]


class TargetURLValidationError(ValueError):
    """Raised when a target application URL or resolved address fails safety validation."""


class DNSResolutionError(TargetURLValidationError):
    """Raised when DNS resolution fails or returns unusable results."""


class IPClassification(StrEnum):
    """Deterministic IP address safety categories."""

    PUBLIC = "public"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link_local"
    UNSPECIFIED = "unspecified"
    MULTICAST = "multicast"
    RESERVED = "reserved"
    METADATA = "metadata"


@dataclass(frozen=True)
class ResolvedTarget:
    """Validated target endpoint with resolved IP candidates and preserved hostname."""

    original_url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]
    selected_ip: str
    host_header: str


def _parse_ip(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip = value
    elif isinstance(value, str):
        if "%" in value:
            raise TargetURLValidationError(f"IP address {value!r} must not contain a zone ID.")
        try:
            ip = ipaddress.ip_address(value)
        except ValueError as exc:
            raise TargetURLValidationError(f"Invalid IP address {value!r}.") from exc
    else:
        raise TargetURLValidationError(f"Invalid IP address type {type(value).__name__}.")

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def classify_ip_address(
    value: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> IPClassification:
    """Classify an IPv4 or IPv6 address deterministically using ipaddress."""
    ip = _parse_ip(value)

    if ip in _METADATA_IPS:
        return IPClassification.METADATA
    if ip.is_link_local:
        return IPClassification.LINK_LOCAL
    # Check loopback before is_reserved because Python's ipaddress marks ::1 as reserved.
    if ip.is_loopback:
        return IPClassification.LOOPBACK
    if ip.is_unspecified:
        return IPClassification.UNSPECIFIED
    if ip.is_multicast:
        return IPClassification.MULTICAST
    if ip.is_reserved:
        return IPClassification.RESERVED
    if any(ip in network for network in _ALLOWED_PRIVATE_NETWORKS):
        return IPClassification.PRIVATE
    if not ip.is_global or ip.is_private:
        return IPClassification.RESERVED
    return IPClassification.PUBLIC


def validate_ip_address(
    value: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_network: bool = False,
    allow_loopback: bool = True,
) -> IPClassification:
    """Validate an IP address against the unified FeatureGuard IP safety policy."""
    ip = _parse_ip(value)
    classification = classify_ip_address(ip)

    if classification is IPClassification.METADATA:
        raise TargetURLValidationError(
            f"Target IP {ip} is a known cloud metadata address and is not allowed."
        )
    if classification is IPClassification.LINK_LOCAL:
        raise TargetURLValidationError(
            f"Target IP {ip} is a link-local address and is not allowed."
        )
    if classification in (
        IPClassification.UNSPECIFIED,
        IPClassification.MULTICAST,
        IPClassification.RESERVED,
    ):
        raise TargetURLValidationError(
            f"Target IP {ip} is in a {classification.value} range and is not allowed."
        )
    if classification is IPClassification.LOOPBACK:
        if not allow_loopback:
            raise TargetURLValidationError(
                f"Target IP {ip} is a loopback address and allow_loopback is False."
            )
        return classification
    if classification is IPClassification.PRIVATE:
        if not allow_private_network:
            raise TargetURLValidationError(
                f"Target IP {ip} is in a private network and allow_private_network is False."
            )
        return classification

    return classification


def _validate_port(netloc: str, parsed_port: int | None) -> None:
    """Validate that any port in netloc is well-formed and within 1..65535."""
    host_port = netloc.rsplit("@", 1)[-1]
    if host_port.startswith("["):
        closing = host_port.find("]")
        if closing == -1:
            raise TargetURLValidationError("Malformed IPv6 host in target URL.")
        remainder = host_port[closing + 1 :]
        if remainder.startswith(":") and len(remainder) == 1:
            raise TargetURLValidationError("Target URL contains an empty port.")
    elif ":" in host_port and host_port.endswith(":"):
        raise TargetURLValidationError("Target URL contains an empty port.")

    if parsed_port is not None and not (1 <= parsed_port <= 65535):
        raise TargetURLValidationError(
            f"Invalid port {parsed_port}: must be between 1 and 65535."
        )


def _validate_hostname(hostname: str, *, allow_loopback: bool = True) -> None:
    """Validate a non-IP hostname syntactically and check metadata/loopback rules."""
    if hostname in _METADATA_HOSTNAMES:
        raise TargetURLValidationError(
            f"Target hostname {hostname!r} is a known metadata hostname and is not allowed."
        )

    if not allow_loopback and (hostname == "localhost" or hostname.endswith(".localhost")):
        raise TargetURLValidationError(
            f"Target hostname {hostname!r} is a loopback hostname and allow_loopback is False."
        )

    if len(hostname) > 253:
        raise TargetURLValidationError("Target hostname exceeds maximum length of 253.")

    labels = hostname.split(".")
    if any(not label or not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise TargetURLValidationError(
            f"Target hostname {hostname!r} is malformed."
        )

    if labels[-1].isdigit() or all(_NUMERIC_OR_HEX_LABEL_RE.match(label) for label in labels):
        raise TargetURLValidationError(
            f"Target hostname {hostname!r} appears to be a non-standard numeric IP representation."
        )


def validate_target_url(
    url: str,
    allow_private_network: bool = False,
    *,
    allow_loopback: bool = True,
) -> str:
    """Validate a target REST application URL for syntax and IP-literal safety."""
    if not isinstance(url, str) or not url.strip():
        raise TargetURLValidationError("Target URL must be a non-empty string.")

    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise TargetURLValidationError(
            "Target URL must not contain control characters."
        )

    cleaned = url.strip()
    if any(ch.isspace() for ch in cleaned):
        raise TargetURLValidationError("Target URL must not contain whitespace.")

    if "\\" in cleaned:
        raise TargetURLValidationError("Target URL must not contain backslashes.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise TargetURLValidationError(f"Malformed target URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise TargetURLValidationError(
            f"Unsupported URL scheme {parsed.scheme!r}: only http and https are allowed."
        )

    if parsed.username is not None or parsed.password is not None:
        raise TargetURLValidationError(
            "Target URL must not contain embedded username or password credentials."
        )

    if not parsed.netloc or not parsed.hostname:
        raise TargetURLValidationError("Target URL must include a valid hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise TargetURLValidationError(f"Invalid port in target URL: {exc}") from exc

    _validate_port(parsed.netloc, port)

    raw_hostname = parsed.hostname.lower()
    hostname = raw_hostname[:-1] if raw_hostname.endswith(".") else raw_hostname
    if not hostname:
        raise TargetURLValidationError("Target URL must include a valid hostname.")

    if "%" in hostname:
        raise TargetURLValidationError("Target URL must not contain an IPv6 zone ID.")

    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        _validate_hostname(hostname, allow_loopback=allow_loopback)
    else:
        validate_ip_address(
            ip,
            allow_private_network=allow_private_network,
            allow_loopback=allow_loopback,
        )

    return cleaned


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve hostname via socket.getaddrinfo and return unique IP strings in order."""
    try:
        records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise DNSResolutionError(
            f"DNS resolution failed for {hostname!r}: {exc}"
        ) from exc

    ips: list[str] = []
    for record in records:
        sockaddr = record[4]
        if sockaddr:
            ip_str = str(sockaddr[0])
            if ip_str not in ips:
                ips.append(ip_str)
    return ips


def _format_host_header(hostname: str, port: int, scheme: str, is_ip_literal: bool) -> str:
    host_part = f"[{hostname}]" if (is_ip_literal and ":" in hostname) else hostname
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return host_part
    return f"{host_part}:{port}"


def resolve_and_validate_target(
    url: str,
    *,
    allow_private_network: bool = False,
    allow_loopback: bool = True,
    resolver: DNSResolver | None = None,
) -> ResolvedTarget:
    """Validate target URL, resolve any hostname via DNS, and validate every IP."""
    cleaned = validate_target_url(
        url,
        allow_private_network=allow_private_network,
        allow_loopback=allow_loopback,
    )
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    raw_hostname = (parsed.hostname or "").lower()
    hostname = raw_hostname[:-1] if raw_hostname.endswith(".") else raw_hostname
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)

    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        active_resolver = resolver or default_dns_resolver
        try:
            raw_ips = list(active_resolver(hostname, port))
        except DNSResolutionError:
            raise
        except Exception as exc:
            raise DNSResolutionError(
                f"DNS resolution failed for {hostname!r}: {exc}"
            ) from exc

        if not raw_ips:
            raise DNSResolutionError(
                f"DNS resolution returned no addresses for {hostname!r}."
            ) from None

        validated_ips: list[str] = []
        for raw_ip in raw_ips:
            parsed_ip = _parse_ip(raw_ip)
            validate_ip_address(
                parsed_ip,
                allow_private_network=allow_private_network,
                allow_loopback=allow_loopback,
            )
            ip_text = str(parsed_ip)
            if ip_text not in validated_ips:
                validated_ips.append(ip_text)

        host_header = _format_host_header(hostname, port, scheme, is_ip_literal=False)
        return ResolvedTarget(
            original_url=cleaned,
            scheme=scheme,
            hostname=hostname,
            port=port,
            resolved_ips=tuple(validated_ips),
            selected_ip=validated_ips[0],
            host_header=host_header,
        )

    normalized_ip = str(_parse_ip(ip_literal))
    host_header = _format_host_header(hostname, port, scheme, is_ip_literal=True)
    return ResolvedTarget(
        original_url=cleaned,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=(normalized_ip,),
        selected_ip=normalized_ip,
        host_header=host_header,
    )
