"""Unit tests for alive_probe TLS handling without network access."""

from __future__ import annotations

import ssl
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import URLError

from osint_ai.collectors import alive_probe


class FakeResponse:
    def __init__(self, url: str = "https://sso.example.edu", status: int = 200) -> None:
        self.status = status
        self.headers = {
            "content-type": "text/html; charset=utf-8",
            "server": "nginx",
        }
        self._url = url

    def read(self, _limit: int) -> bytes:
        return b"<html><title>SSO Login</title></html>"

    def geturl(self) -> str:
        return self._url

    def getcode(self) -> int:
        return self.status


def _settings() -> SimpleNamespace:
    return SimpleNamespace(user_agent="unit-test", timeout=1.0, enable_favicon=False)


class TlsClassificationTests(unittest.TestCase):
    def test_classify_tls_error_labels_common_verification_failures(self) -> None:
        self.assertEqual(alive_probe.classify_tls_error(ssl.SSLError("certificate has expired")), "expired")
        self.assertEqual(alive_probe.classify_tls_error(ssl.SSLError("self signed certificate")), "self_signed")
        self.assertEqual(alive_probe.classify_tls_error(ssl.SSLError("hostname mismatch")), "san_mismatch")
        self.assertEqual(alive_probe.classify_tls_error(ssl.SSLError("wrong version number")), "protocol_error")

    def test_classify_probe_failure_preserves_tls_label(self) -> None:
        failure = alive_probe.classify_probe_failure(URLError(ssl.SSLError("self signed certificate")))
        self.assertEqual(failure["reason"], "tls_error")
        self.assertEqual(failure["tls_error"], "self_signed")


class VerifyFalseFallbackTests(unittest.TestCase):
    def test_probe_target_retries_with_verify_false_after_tls_error(self) -> None:
        calls: list[bool] = []

        def fake_open(url, headers, timeout, verify_tls=True):  # noqa: ANN001
            calls.append(verify_tls)
            if verify_tls:
                raise ssl.SSLError("certificate has expired")
            return FakeResponse(url), []

        with patch.object(alive_probe, "_open_url", side_effect=fake_open):
            asset, failure = alive_probe.probe_target_with_failure("https://sso.example.edu", settings=_settings())

        self.assertIsNone(failure)
        self.assertIsNotNone(asset)
        self.assertEqual(calls, [True, False])
        self.assertEqual(asset.tls_error, "expired")
        self.assertEqual(asset.metadata["title"], "SSO Login")

    def test_probe_failure_returns_fallback_error_when_verify_false_also_fails(self) -> None:
        def fake_open(url, headers, timeout, verify_tls=True):  # noqa: ANN001
            if verify_tls:
                raise ssl.SSLError("hostname mismatch")
            raise TimeoutError("timed out")

        with patch.object(alive_probe, "_open_url", side_effect=fake_open):
            asset, failure = alive_probe.probe_target_with_failure("https://sso.example.edu", settings=_settings())

        self.assertIsNone(asset)
        self.assertEqual(failure["reason"], "timeout")


if __name__ == "__main__":
    unittest.main()
