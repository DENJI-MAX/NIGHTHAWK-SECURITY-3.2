import unittest
from unittest.mock import patch

from scanner.scope import validate_target, _is_public_ip


class ScopeValidationTests(unittest.TestCase):
    def test_reject_private_ipv4(self):
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.9",
                   "169.254.1.1", "0.0.0.0", "255.255.255.255"):
            self.assertFalse(_is_public_ip(ip), ip)

    def test_reject_private_ipv6(self):
        for ip in ("::1", "fe80::1", "fc00::1", "::"):
            self.assertFalse(_is_public_ip(ip), ip)

    def test_accept_public_ip(self):
        self.assertTrue(_is_public_ip("93.184.216.34"))
        self.assertTrue(_is_public_ip("2606:2800:220:1::1"))

    def test_reject_missing_target(self):
        with self.assertRaises(ValueError):
            validate_target("")
        with self.assertRaises(ValueError):
            validate_target(None)

    @patch("scanner.scope.socket.getaddrinfo")
    def test_reject_bad_scheme(self, dns):
        with self.assertRaises(ValueError):
            validate_target("ftp://example.com")

    @patch("scanner.scope.socket.getaddrinfo")
    def test_reject_query_and_fragment(self, dns):
        with self.assertRaises(ValueError):
            validate_target("https://example.com/?x=1")
        with self.assertRaises(ValueError):
            validate_target("https://example.com/#frag")

    @patch("scanner.scope.socket.getaddrinfo")
    def test_reject_odd_port(self, dns):
        with self.assertRaises(ValueError):
            validate_target("https://example.com:8080")

    @patch("scanner.scope.socket.getaddrinfo")
    def test_reject_private_resolution(self, dns):
        dns.return_value = [(2, 1, 6, "", ("10.1.2.3", 0))]
        with self.assertRaises(ValueError):
            validate_target("https://internal.example.com")

    @patch("scanner.scope.socket.getaddrinfo")
    def test_accept_public_resolution(self, dns):
        dns.return_value = [(2, 1, 6, "", ("93.184.216.34", 0))]
        url, host, ips = validate_target("https://example.com")
        self.assertEqual(host, "example.com")
        self.assertEqual(ips, ["93.184.216.34"])
        self.assertTrue(url.startswith("https://"))


if __name__ == "__main__":
    unittest.main()
