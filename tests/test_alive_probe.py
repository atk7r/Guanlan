"""Unit tests for alive_probe TLS handling without network access."""

from __future__ import annotations

import ssl
import unittest
from urllib.error import URLError

from osint_ai.collectors import alive_probe


class TlsClassificationTests(unittest.TestCase):
    def test_classify_tls_error_labels_common_verification_failures(self) -> None:
        self.assertEqual(alive_probe._classify_tls_error(ssl.SSLError("certificate has expired")), "expired")
        self.assertEqual(alive_probe._classify_tls_error(ssl.SSLError("self signed certificate")), "self_signed")
        self.assertEqual(alive_probe._classify_tls_error(ssl.SSLError("hostname mismatch")), "san_mismatch")
        self.assertEqual(alive_probe._classify_tls_error(ssl.SSLError("wrong version number")), "protocol_error")

    def test_classify_probe_failure_preserves_tls_label(self) -> None:
        failure = alive_probe.classify_probe_failure(URLError(ssl.SSLError("self signed certificate")))
        self.assertEqual(failure["reason"], "tls_error")
        self.assertEqual(failure["tls_error"], "self_signed")


if __name__ == "__main__":
    unittest.main()
