"""Proxy helpers for collectors that explicitly opt in.

The module currently serves Hunter only, but the provider interface is small
enough to support future proxy pools or random selection without changing
collector code.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote

from agents.collect_agent.config_loader import Socks5ProxyConfig, load_hunter_proxy_config


@dataclass(frozen=True)
class ProxyEndpoint:
    """A concrete proxy endpoint usable by HTTP clients."""

    scheme: str
    host: str
    port: int
    username: str = ""
    password: str = ""

    def url(self) -> str:
        auth = ""
        if self.username:
            auth = quote(self.username, safe="")
            if self.password:
                auth = f"{auth}:{quote(self.password, safe='')}"
            auth = f"{auth}@"
        return f"{self.scheme}://{auth}{self.host}:{self.port}"


class ProxyProvider:
    """Return proxy endpoints for a collector.

    This is deterministic today. Later it can load multiple endpoints and pick
    from a pool without changing collector call sites.
    """

    def proxy_for(self, collector: str) -> ProxyEndpoint | None:
        normalized = collector.strip().lower()
        if normalized != "hunter":
            return None
        return hunter_socks5_proxy()


def hunter_socks5_proxy() -> ProxyEndpoint | None:
    config = load_hunter_proxy_config()
    return endpoint_from_config(config)


def endpoint_from_config(config: Socks5ProxyConfig) -> ProxyEndpoint | None:
    if not config.enabled:
        return None
    return ProxyEndpoint(
        scheme=config.scheme,
        host=config.host,
        port=config.port,
        username=config.username,
        password=config.password,
    )


def httpx_proxy_for(collector: str) -> str | None:
    endpoint = ProxyProvider().proxy_for(collector)
    return endpoint.url() if endpoint else None
