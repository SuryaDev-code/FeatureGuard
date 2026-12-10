"""Unit tests for target URL safety validation in featureguard.safety."""

import unittest

from featureguard.safety import TargetURLValidationError, validate_target_url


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


if __name__ == "__main__":
    unittest.main()
