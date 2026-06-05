"""Unit tests for the 0.zone collector parser."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from osint_ai.collectors.zerozone import _parse_zerozone_results, zerozone_search


class ZerozoneParserTests(unittest.TestCase):
    def test_parse_site_response(self) -> None:
        data = {
            "code": 0,
            "message": "success",
            "data": [
                {
                    "_id": "http--mail.example.com",
                    "sort": [1725027517000],
                    "ip": "192.0.2.10",
                    "port": "80",
                    "url": "http://mail.example.com",
                    "title": "Example Mail",
                    "service": "http",
                    "component": "nginx",
                    "status_code": "200",
                    "company": ["Example Inc."],
                }
            ],
        }

        assets = _parse_zerozone_results(data, query="example.com", query_type="site")

        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].asset, "http://mail.example.com")
        self.assertEqual(assets[0].asset_type, "url")
        self.assertEqual(assets[0].source, "zerozone")
        self.assertEqual(assets[0].raw["query"], "example.com")
        self.assertNotIn("zone_key_id", assets[0].raw)
        self.assertEqual(assets[0].metadata["title"], "Example Mail")
        self.assertEqual(assets[0].metadata["ip"], "192.0.2.10")

    def test_parse_code_200_response(self) -> None:
        data = {
            "code": 200,
            "message": "success",
            "data": [
                {
                    "ip": "192.0.2.11",
                    "port": "443",
                    "url": "https://login.example.com",
                    "title": "Login",
                    "service": "https",
                }
            ],
        }

        assets = _parse_zerozone_results(data, query="example.com", query_type="site")

        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].asset, "https://login.example.com")

    def test_parse_error_response_returns_empty(self) -> None:
        self.assertEqual(_parse_zerozone_results({"code": 1, "message": "invalid key"}, "q"), [])


class ZerozoneCredentialTests(unittest.TestCase):
    def test_missing_key_skips_without_request(self) -> None:
        with patch.dict("os.environ", {}, clear=True), patch("osint_ai.collectors.zerozone.request.urlopen") as urlopen:
            self.assertEqual(zerozone_search("example.com"), [])
            urlopen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
