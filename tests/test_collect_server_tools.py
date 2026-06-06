"""Tests for collect-agent MCP compact JSON views."""

from __future__ import annotations

import unittest

from osint_mcp.collect_server.tools import _compact_asset


class CollectServerToolsTests(unittest.TestCase):
    def test_compact_asset_includes_domain_ip_linkage(self) -> None:
        compact = _compact_asset(
            {
                "asset": "1.1.1.1",
                "asset_type": "ip",
                "source": "dns",
                "metadata": {
                    "resolved_domains": ["mail.example.edu"],
                    "real_ips": ["2.2.2.2"],
                },
                "raw": {},
            }
        )

        self.assertEqual(compact["resolved_domains"], ["mail.example.edu"])
        self.assertEqual(compact["real_ips"], ["2.2.2.2"])

    def test_compact_asset_defaults_linkage_to_empty_lists(self) -> None:
        compact = _compact_asset({"asset": "https://www.example.edu", "metadata": {}, "raw": {}})

        self.assertEqual(compact["resolved_domains"], [])
        self.assertEqual(compact["real_ips"], [])


if __name__ == "__main__":
    unittest.main()
