"""Initial target URL validation layer for FeatureGuard.

Note: This module performs syntactic and IP-literal validation only.
It does NOT perform DNS resolution, DNS rebinding protection, redirect
validation, or connection-time IP enforcement; those controls belong in
the HTTP runner milestone.
"""

import ipaddress
import re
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

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(?:[0-9]+|0x[0-9a-f]+)$")


class TargetURLValidationError(ValueError):
    """Raised when a target application URL fails safety validation."""


def _validate_port(netloc: str, parsed_port: int | None) -> None:
    """Validate that any port in netloc is well-formed and within 1..65535."""
    # Reject empty trailing colon such as "http://example.com:" or "http://[::1]:"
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


def _validate_ip_address(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_network: bool,
) -> None:
    """Validate an IP literal against metadata, link-local, loopback, and private rules."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if ip in _METADATA_IPS:
        raise TargetURLValidationError(
            f"Target IP {ip} is a known cloud metadata address and is not allowed."
        )

    if ip.is_link_local:
        raise TargetURLValidationError(
            f"Target IP {ip} is a link-local address and is not allowed."
        )

    if ip.is_loopback:
        return

    if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        raise TargetURLValidationError(
            f"Target IP {ip} is in a reserved or non-routable range and is not allowed."
        )

    if ip.is_private and not allow_private_network:
        raise TargetURLValidationError(
            f"Target IP {ip} is in a private network and allow_private_network is False."
        )


def _validate_hostname(hostname: str) -> None:
    """Validate a non-IP hostname syntactically and check metadata blocklist."""
    if hostname in _METADATA_HOSTNAMES:
        raise TargetURLValidationError(
            f"Target hostname {hostname!r} is a known metadata hostname and is not allowed."
        )

    if len(hostname) > 253:
        raise TargetURLValidationError("Target hostname exceeds maximum length of 253.")

    labels = hostname.split(".")
    if any(not label or not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise TargetURLValidationError(
            f"Target hostname {hostname!r} is malformed."
        )

    # Reject alternative numeric IP forms (e.g. 2852039166, 0x7f000001, 0177.0.0.1, 127.1)
    # and invalid all-numeric TLDs.
    if labels[-1].isdigit() or all(_NUMERIC_OR_HEX_LABEL_RE.match(label) for label in labels):
        raise TargetURLValidationError(
            f"Target hostname {hostname!r} appears to be a non-standard numeric IP representation."
        )


def validate_target_url(url: str, allow_private_network: bool = False) -> str:
    """Validate a target REST application URL for basic syntax and IP-literal safety.

    Returns the stripped URL string if valid, or raises TargetURLValidationError
    (a ValueError subclass) if validation fails.
    """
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

    # Reject IPv6 zone identifiers (e.g. fe80::1%eth0)
    if "%" in hostname:
        raise TargetURLValidationError("Target URL must not contain an IPv6 zone ID.")

    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        _validate_hostname(hostname)
    else:
        _validate_ip_address(ip, allow_private_network=allow_private_network)

    return cleaned
