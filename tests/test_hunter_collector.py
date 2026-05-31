"""Unit tests for the Hunter collector parser and credentials."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from osint_ai.collectors.hunter import _params, _parse_hunter_results, get_hunter_api_key, hunter_search, is_hunter_configured


class HunterParserTests(unittest.TestCase):
    def test_parse_search_response(self) -> None:
        data = {
            "code": 200,
            "data": {
                "arr": [
                    {
                        "ip": "192.0.2.10",
                        "port": 443,
                        "domain": "mail.example.com",
                        "protocol": "https",
                        "url": "https://mail.example.com",
                        "web_title": "Example Mail",
                        "company": "Example Org",
                        "status_code": 200,
                    }
                ]
            },
        }

        assets = _parse_hunter_results(data, query='domain="example.com"')

        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].asset, "https://mail.example.com")
        self.assertEqual(assets[0].asset_type, "url")
        self.assertEqual(assets[0].source, "hunter")
        self.assertEqual(assets[0].raw["query"], 'domain="example.com"')
        self.assertEqual(assets[0].metadata["title"], "Example Mail")
        self.assertEqual(assets[0].metadata["ip"], "192.0.2.10")

    def test_parse_error_response_returns_empty(self) -> None:
        self.assertEqual(_parse_hunter_results({"code": 401, "message": "invalid key"}, "q"), [])

    def test_params_encode_query_and_bucket_page_size(self) -> None:
        params = _params('ip="1.1.1.1"', "secret", size=25, page=2, start_time="2025-01-01", end_time="2025-02-01")
        self.assertEqual(params["api-key"], "secret")
        self.assertEqual(params["search"], "aXA9IjEuMS4xLjEi")
        self.assertEqual(params["page"], 2)
        self.assertEqual(params["page_size"], 50)
        self.assertEqual(params["is_web"], 3)
        self.assertEqual(params["start_time"], "2025-01-01 00:00:00")
        self.assertEqual(params["end_time"], "2025-02-01 23:59:59")


class HunterCredentialTests(unittest.TestCase):
    def test_missing_key_skips(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(hunter_search("example.com"), [])

    def test_qianxin_hunter_key_alias_is_supported(self) -> None:
        with patch.dict("os.environ", {"QAX_HUNTER_API_KEY": "alias-key"}, clear=True):
            self.assertTrue(is_hunter_configured())
            self.assertEqual(get_hunter_api_key(), "alias-key")

    def test_qianxin_hunter_primary_key_is_supported(self) -> None:
        with patch.dict("os.environ", {"QIANXIN_HUNTER_API_KEY": "primary-key"}, clear=True):
            self.assertTrue(is_hunter_configured())
            self.assertEqual(get_hunter_api_key(), "primary-key")


if __name__ == "__main__":
    unittest.main()
