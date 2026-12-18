"""Unit tests for target URL safety validation in featureguard.safety."""

import unittest

from featureguard.safety import (
    DNSResolutionError,
    IPClassification,
    ResolvedTarget,
    TargetURLValidationError,
    classify_ip_address,
    resolve_and_validate_target,
    validate_ip_address,
    validate_target_url,
)


class TestValidateTargetURLAllowed(unittest.TestCase):
    """Tests for valid target URLs."""

    def test_valid_http_and_https_urls(self) -> None:
        self.assertEqual(
            validate_target_url("http://example.com/api"),
            "http://example.com/api",
        )
        self.assertEqual(
            validate_target_url("https://api.example.com:8443/v1"),
            "https://api.example.com:8443/v1",
        )
        self.assertEqual(
            validate_target_url("  HTTP://Example.COM./api  "),
            "HTTP://Example.COM./api",
        )

    def test_localhost_and_loopback_allowed_by_default(self) -> None:
        self.assertEqual(
            validate_target_url("http://localhost:8000"),
            "http://localhost:8000",
        )
        self.assertEqual(
            validate_target_url("http://127.0.0.1:8000/health"),
            "http://127.0.0.1:8000/health",
        )
        self.assertEqual(
            validate_target_url("http://[::1]:8000/health"),
            "http://[::1]:8000/health",
        )

    def test_public_ip_addresses_allowed(self) -> None:
        self.assertEqual(
            validate_target_url("https://93.184.216.34"),
            "https://93.184.216.34",
        )
        self.assertEqual(
            validate_target_url("https://[2606:2800:220:1:248:1893:25c8:1946]:443"),
            "https://[2606:2800:220:1:248:1893:25c8:1946]:443",
        )

    def test_private_ip_allowed_only_when_explicitly_permitted(self) -> None:
        for url in (
            "http://10.0.0.5:8080",
            "http://192.168.1.10:8000",
            "http://[fd12:3456:789a::1]:8000",
        ):
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url, allow_private_network=False)
                self.assertEqual(
                    validate_target_url(url, allow_private_network=True),
                    url,
                )


class TestValidateTargetURLRejected(unittest.TestCase):
    """Tests for rejected target URLs."""

    def test_invalid_schemes_rejected(self) -> None:
        for url in ("ftp://example.com", "file:///etc/passwd", "javascript:alert(1)"):
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url)

    def test_missing_or_malformed_hostnames_rejected(self) -> None:
        for url in (
            "",
            "   ",
            "http:///path",
            "https://",
            "http://bad..host",
            "http://-invalid.example.com",
            "http://example.com/with space",
        ):
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url)

    def test_embedded_credentials_rejected(self) -> None:
        for url in (
            "http://user:pass@localhost:8000",
            "https://token@example.com",
            "http://@example.com",
        ):
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url)

    def test_invalid_ports_rejected(self) -> None:
        for url in (
            "http://localhost:99999",
            "http://localhost:abc",
            "http://localhost:0",
            "http://localhost:",
            "http://[::1]:",
        ):
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url)

    def test_link_local_and_metadata_always_rejected(self) -> None:
        blocked = (
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.10.20",
            "http://100.100.100.200/latest/meta-data/",
            "http://[fe80::1]:8000",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata/",
        )
        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url, allow_private_network=False)
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url, allow_private_network=True)

    def test_unspecified_ip_rejected(self) -> None:
        for url in ("http://0.0.0.0:8000", "http://[::]:8000"):
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url, allow_private_network=True)

    def test_malformed_ipv6_rejected(self) -> None:
        for url in ("http://[::1", "http://[fe80::1%eth0]:8000"):
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url)

    def test_control_chars_and_backslashes_rejected(self) -> None:
        for url in (
            "http://localhost:8000\x00/api",
            "http://localhost:8000\n",
            "http://localhost:8000\t",
            "http://example.com\\@169.254.169.254",
            "http://169.254.169.254\\foo",
        ):
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url)

    def test_multiple_trailing_dots_and_percent_encoded_host_rejected(self) -> None:
        for url in (
            "http://example.com../api",
            "http://%6c%6f%63%61%6c%68%6f%73%74:8000",
            "http://METADATA.GOOGLE.INTERNAL./",
        ):
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url)

    def test_alternative_numeric_ip_representations_rejected(self) -> None:
        for url in (
            "http://2130706433/",
            "http://2852039166/latest/meta-data/",
            "http://0x7f000001/",
            "http://0xa9fea9fe/",
            "http://0177.0.0.1/",
            "http://127.1/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(TargetURLValidationError):
                    validate_target_url(url, allow_private_network=True)


class TestIPClassificationAndPolicy(unittest.TestCase):
    """Tests for deterministic IP classification and unified IP safety policy."""

    def test_classify_ip_categories(self) -> None:
        cases = [
            ("93.184.216.34", IPClassification.PUBLIC),
            ("2606:2800:220:1:248:1893:25c8:1946", IPClassification.PUBLIC),
            ("10.0.0.1", IPClassification.PRIVATE),
            ("fd12:3456:789a::1", IPClassification.PRIVATE),
            ("127.0.0.1", IPClassification.LOOPBACK),
            ("::1", IPClassification.LOOPBACK),
            ("169.254.10.20", IPClassification.LINK_LOCAL),
            ("fe80::1", IPClassification.LINK_LOCAL),
            ("169.254.169.254", IPClassification.METADATA),
            ("100.100.100.200", IPClassification.METADATA),
            ("fd00:ec2::254", IPClassification.METADATA),
            ("0.0.0.0", IPClassification.UNSPECIFIED),
            ("::", IPClassification.UNSPECIFIED),
            ("224.0.0.1", IPClassification.MULTICAST),
            ("ff02::1", IPClassification.MULTICAST),
            ("240.0.0.1", IPClassification.RESERVED),
            ("100.64.0.1", IPClassification.RESERVED),
            ("192.0.2.1", IPClassification.RESERVED),
            ("198.51.100.1", IPClassification.RESERVED),
            ("203.0.113.1", IPClassification.RESERVED),
            ("198.18.0.1", IPClassification.RESERVED),
            ("192.0.0.1", IPClassification.RESERVED),
            ("2001:db8::1", IPClassification.RESERVED),
            ("2001:2::1", IPClassification.RESERVED),
            ("2001::1", IPClassification.RESERVED),
            ("::ffff:100.64.0.1", IPClassification.RESERVED),
            ("::ffff:192.0.2.1", IPClassification.RESERVED),
            ("::ffff:169.254.169.254", IPClassification.METADATA),
            ("::ffff:192.168.1.5", IPClassification.PRIVATE),
            ("172.16.5.10", IPClassification.PRIVATE),
        ]
        for addr, expected in cases:
            with self.subTest(addr=addr):
                self.assertIs(classify_ip_address(addr), expected)

    def test_special_purpose_ranges_blocked_even_with_private_opt_in(self) -> None:
        always_blocked = (
            "100.64.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "192.0.0.1",
            "2001:db8::1",
            "2001:2::1",
            "2001::1",
        )
        for addr in always_blocked:
            with self.subTest(addr=addr):
                with self.assertRaises(TargetURLValidationError):
                    validate_ip_address(addr, allow_private_network=True)

    def test_rfc1918_and_ula_allowed_with_private_opt_in(self) -> None:
        for addr in ("10.0.0.5", "172.16.0.10", "192.168.1.10", "fd12:3456:789a::1"):
            with self.subTest(addr=addr):
                with self.assertRaises(TargetURLValidationError):
                    validate_ip_address(addr, allow_private_network=False)
                self.assertIs(
                    validate_ip_address(addr, allow_private_network=True),
                    IPClassification.PRIVATE,
                )

    def test_loopback_policy_toggle(self) -> None:
        self.assertIs(
            validate_ip_address("127.0.0.1", allow_loopback=True),
            IPClassification.LOOPBACK,
        )
        with self.assertRaises(TargetURLValidationError):
            validate_ip_address("127.0.0.1", allow_loopback=False)
        with self.assertRaises(TargetURLValidationError):
            validate_target_url("http://localhost:8000", allow_loopback=False)


class TestResolveAndValidateTarget(unittest.TestCase):
    """Tests for mocked DNS resolution safety and IP-literal handling."""

    def test_ipv4_and_ipv6_hostname_resolution_preserves_host(self) -> None:
        def fake_resolver(host: str, port: int) -> list[str]:
            self.assertEqual(host, "api.example.com")
            self.assertEqual(port, 8443)
            return ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]

        target = resolve_and_validate_target(
            "https://Api.Example.COM:8443/v1",
            resolver=fake_resolver,
        )
        self.assertIsInstance(target, ResolvedTarget)
        self.assertEqual(target.hostname, "api.example.com")
        self.assertEqual(target.host_header, "api.example.com:8443")
        self.assertEqual(
            target.resolved_ips,
            ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"),
        )
        self.assertEqual(target.selected_ip, "93.184.216.34")

    def test_mixed_dns_results_reject_entire_target(self) -> None:
        for bad_ip in (
            "169.254.169.254",
            "10.0.0.5",
            "fe80::1",
            "::ffff:169.254.169.254",
            "0.0.0.0",
        ):
            with self.subTest(bad_ip=bad_ip):
                with self.assertRaises(TargetURLValidationError):
                    resolve_and_validate_target(
                        "https://api.example.com/v1",
                        resolver=lambda _h, _p, ip=bad_ip: ["93.184.216.34", ip],
                    )

    def test_private_dns_result_respects_opt_in(self) -> None:
        def resolver(_h: str, _p: int) -> list[str]:
            return ["10.0.0.15"]
        with self.assertRaises(TargetURLValidationError):
            resolve_and_validate_target(
                "http://internal.service.local:8080",
                allow_private_network=False,
                resolver=resolver,
            )
        target = resolve_and_validate_target(
            "http://internal.service.local:8080",
            allow_private_network=True,
            resolver=resolver,
        )
        self.assertEqual(target.selected_ip, "10.0.0.15")
        self.assertEqual(target.host_header, "internal.service.local:8080")

    def test_empty_dns_result_raises_dns_resolution_error(self) -> None:
        with self.assertRaises(DNSResolutionError):
            resolve_and_validate_target(
                "https://api.example.com",
                resolver=lambda _h, _p: [],
            )

    def test_dns_resolver_failure_raises_dns_resolution_error(self) -> None:
        def failing_resolver(_h: str, _p: int) -> list[str]:
            raise OSError("Name or service not known")

        with self.assertRaises(DNSResolutionError):
            resolve_and_validate_target(
                "https://api.example.com",
                resolver=failing_resolver,
            )

    def test_ip_literal_skips_dns_resolver(self) -> None:
        def fail_if_called(_h: str, _p: int) -> list[str]:
            raise AssertionError("DNS resolver should not be called for IP literals")

        target = resolve_and_validate_target(
            "http://[::1]:8000/health",
            resolver=fail_if_called,
        )
        self.assertEqual(target.resolved_ips, ("::1",))
        self.assertEqual(target.selected_ip, "::1")
        self.assertEqual(target.host_header, "[::1]:8000")


if __name__ == "__main__":
    unittest.main()
