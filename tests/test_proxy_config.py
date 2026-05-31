"""Tests for collector-scoped proxy configuration."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agents.collect_agent.config_loader import load_hunter_proxy_config
from osint_ai.proxy import ProxyProvider, endpoint_from_config


def _write_config(body: str) -> Path:
    tmp = tempfile.NamedTemporaryFile("w", suffix=".ini", delete=False, encoding="utf-8")
    tmp.write(body)
    tmp.close()
    return Path(tmp.name)


class HunterProxyConfigTests(unittest.TestCase):
    def test_missing_section_defaults_disabled(self) -> None:
        path = _write_config("[collect_agent]\ndev = true\n")
        self.addCleanup(path.unlink)
        config = load_hunter_proxy_config(path)
        self.assertFalse(config.enabled)

    def test_enabled_config_builds_socks5_url(self) -> None:
        path = _write_config(
            "[proxy.hunter]\n"
            "enabled = true\n"
            "scheme = socks5h\n"
            "host = 127.0.0.1\n"
            "port = 1080\n"
            "username = user name\n"
            "password = p@ss\n"
        )
        self.addCleanup(path.unlink)
        endpoint = endpoint_from_config(load_hunter_proxy_config(path))
        self.assertIsNotNone(endpoint)
        self.assertEqual(endpoint.url(), "socks5h://user%20name:p%40ss@127.0.0.1:1080")

    def test_provider_only_serves_hunter(self) -> None:
        provider = ProxyProvider()
        self.assertIsNone(provider.proxy_for("fofa"))
        self.assertIsNone(provider.proxy_for("quake"))


if __name__ == "__main__":
    unittest.main()
