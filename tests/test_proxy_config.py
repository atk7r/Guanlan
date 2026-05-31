"""Tests for collector-scoped proxy configuration."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents.collect_agent.config_loader import load_hunter_proxy_config
from osint_ai.proxy import ProxyProvider, endpoint_from_config


def _write_config(body: str) -> Path:
    tmp = tempfile.NamedTemporaryFile("w", suffix=".ini", delete=False, encoding="utf-8")
    tmp.write(body)
    tmp.close()
    return Path(tmp.name)


_PROXY_ENV_NAMES = (
    "HUNTER_PROXY_HOST",
    "HUNTER_PROXY_PORT",
    "HUNTER_PROXY_USERNAME",
    "HUNTER_PROXY_USER",
    "HUNTER_PROXY_PASSWORD",
    "HUNTER_PROXY_PASS",
)


def _clear_proxy_env() -> dict[str, str]:
    return {name: "" for name in _PROXY_ENV_NAMES}


class HunterProxyConfigTests(unittest.TestCase):
    def test_missing_section_defaults_disabled(self) -> None:
        path = _write_config("[collect_agent]\ndev = true\n")
        self.addCleanup(path.unlink)
        with patch.dict("os.environ", _clear_proxy_env(), clear=False):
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
        with patch.dict("os.environ", _clear_proxy_env(), clear=False):
            endpoint = endpoint_from_config(load_hunter_proxy_config(path))
        self.assertIsNotNone(endpoint)
        self.assertEqual(endpoint.url(), "socks5h://user%20name:p%40ss@127.0.0.1:1080")

    def test_env_overrides_config_credentials(self) -> None:
        path = _write_config(
            "[proxy.hunter]\n"
            "enabled = true\n"
            "scheme = socks5h\n"
            "host = 10.0.0.1\n"
            "port = 9999\n"
            "username = file-user\n"
            "password = file-pass\n"
        )
        self.addCleanup(path.unlink)
        env = {
            "HUNTER_PROXY_HOST": "127.0.0.1",
            "HUNTER_PROXY_PORT": "1080",
            "HUNTER_PROXY_USERNAME": "env-user",
            "HUNTER_PROXY_PASSWORD": "env-pass",
            "HUNTER_PROXY_USER": "",
            "HUNTER_PROXY_PASS": "",
        }
        with patch.dict("os.environ", env, clear=False):
            endpoint = endpoint_from_config(load_hunter_proxy_config(path))
        self.assertIsNotNone(endpoint)
        self.assertEqual(endpoint.url(), "socks5h://env-user:env-pass@127.0.0.1:1080")

    def test_enabled_without_host_falls_back_to_direct(self) -> None:
        path = _write_config("[proxy.hunter]\nenabled = true\nscheme = socks5\n")
        self.addCleanup(path.unlink)
        with patch.dict("os.environ", _clear_proxy_env(), clear=False):
            config = load_hunter_proxy_config(path)
        self.assertFalse(config.enabled)
        self.assertIsNone(endpoint_from_config(config))

    def test_provider_only_serves_hunter(self) -> None:
        provider = ProxyProvider()
        self.assertIsNone(provider.proxy_for("fofa"))
        self.assertIsNone(provider.proxy_for("quake"))


if __name__ == "__main__":
    unittest.main()
