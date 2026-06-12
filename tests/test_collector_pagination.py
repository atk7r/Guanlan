"""Tests for FOFA/Quake pagination (config-controlled max_pages).

Verifies the pagination loop: keep fetching while a full page returns, stop
early when a page is short, cap at max_pages, and merge across pages.
"""

from __future__ import annotations

import unittest
from unittest.mock import patch

from osint_ai.collectors import fofa, quake
from osint_ai.config import Settings


def _settings() -> Settings:
    return Settings.from_mode("full")


def _fofa_page(size: int, page: int) -> dict:
    return {"results": [[f"h{page}-{i}.x.com", "1.1.1.1", "443", "https", "T", "nginx"] for i in range(size)]}


def _quake_page(size: int, page: int) -> dict:
    return {
        "data": [
            {"host": f"h{page}-{i}.x.com", "port": 443, "service": {"name": "http", "http": {"title": "T"}}}
            for i in range(size)
        ]
    }


class FofaPaginationTests(unittest.TestCase):
    @patch("osint_ai.collectors.fofa._fofa_credentials", return_value=("e@x.com", "key"))
    def test_full_pages_until_max(self, _creds) -> None:
        size = 2
        with patch("osint_ai.collectors.fofa._fofa_fetch_page", side_effect=lambda q, s, p, e, k, st: _fofa_page(s, p)) as fetch:
            with patch("osint_ai.collectors.fofa.time.sleep"):
                assets = fofa.fofa_search("q", size=size, settings=_settings(), max_pages=3)
        self.assertEqual(fetch.call_count, 3)        # 满页持续翻到 max_pages
        self.assertEqual(len(assets), size * 3)      # 跨页合并

    @patch("osint_ai.collectors.fofa._fofa_credentials", return_value=("e@x.com", "key"))
    def test_short_page_stops_early(self, _creds) -> None:
        size = 2

        def fetch_fn(q, s, p, e, k, st):
            return _fofa_page(s if p == 1 else 1, p)  # 第2页只 1 条 (<size)

        with patch("osint_ai.collectors.fofa._fofa_fetch_page", side_effect=fetch_fn) as fetch:
            with patch("osint_ai.collectors.fofa.time.sleep"):
                assets = fofa.fofa_search("q", size=size, settings=_settings(), max_pages=5)
        self.assertEqual(fetch.call_count, 2)        # 第2页不满，提前停
        self.assertEqual(len(assets), size + 1)

    @patch("osint_ai.collectors.fofa._fofa_credentials", return_value=("e@x.com", "key"))
    def test_fetch_failure_stops(self, _creds) -> None:
        with patch("osint_ai.collectors.fofa._fofa_fetch_page", return_value=None) as fetch:
            assets = fofa.fofa_search("q", size=2, settings=_settings(), max_pages=3)
        self.assertEqual(fetch.call_count, 1)        # 首页失败即停
        self.assertEqual(assets, [])

    @patch("osint_ai.collectors.fofa._fofa_credentials", return_value=("e@x.com", "key"))
    def test_max_pages_one_no_pagination(self, _creds) -> None:
        size = 2
        with patch("osint_ai.collectors.fofa._fofa_fetch_page", side_effect=lambda q, s, p, e, k, st: _fofa_page(s, p)) as fetch:
            assets = fofa.fofa_search("q", size=size, settings=_settings(), max_pages=1)
        self.assertEqual(fetch.call_count, 1)        # max_pages=1 只取首页
        self.assertEqual(len(assets), size)


class QuakePaginationTests(unittest.TestCase):
    @patch("osint_ai.collectors.quake.get_quake_token", return_value="tok")
    def test_full_pages_until_max(self, _tok) -> None:
        size = 2
        with patch("osint_ai.collectors.quake._quake_fetch_page", side_effect=lambda q, s, st0, t, st: _quake_page(s, st0)) as fetch:
            with patch("osint_ai.collectors.quake.time.sleep"):
                assets = quake.quake_search("q", size=size, settings=_settings(), max_pages=3)
        self.assertEqual(fetch.call_count, 3)
        self.assertEqual(len(assets), size * 3)

    @patch("osint_ai.collectors.quake.get_quake_token", return_value="tok")
    def test_short_page_stops_early(self, _tok) -> None:
        size = 2

        def fetch_fn(q, s, start, t, st):
            return _quake_page(s if start == 0 else 1, start)  # 第2页 (start=size) 只 1 条

        with patch("osint_ai.collectors.quake._quake_fetch_page", side_effect=fetch_fn) as fetch:
            with patch("osint_ai.collectors.quake.time.sleep"):
                assets = quake.quake_search("q", size=size, settings=_settings(), max_pages=5)
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(len(assets), size + 1)

    @patch("osint_ai.collectors.quake.get_quake_token", return_value="tok")
    def test_offset_increments_by_size(self, _tok) -> None:
        size = 10
        seen_starts = []

        def fetch_fn(q, s, start, t, st):
            seen_starts.append(start)
            return _quake_page(s, start)  # 满页

        with patch("osint_ai.collectors.quake._quake_fetch_page", side_effect=fetch_fn):
            with patch("osint_ai.collectors.quake.time.sleep"):
                quake.quake_search("q", size=size, settings=_settings(), max_pages=3)
        self.assertEqual(seen_starts, [0, 10, 20])   # start 按 size 递增


if __name__ == "__main__":
    unittest.main()
