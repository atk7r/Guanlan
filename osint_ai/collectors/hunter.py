"""奇安信鹰图 / Hunter asset search collector.

奇安信鹰图 Hunter Search API uses GET https://api.hunter.how/search. The
query parameter is Base64 URL encoded and the API key is passed as the
`api-key` query parameter. Optional SOCKS5 proxying is scoped to this
collector only.
"""

from __future__ import annotations

import base64
import ipaddress
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from urllib.parse import urlparse

from osint_ai.config import Settings
from osint_ai.proxy import httpx_proxy_for
from osint_ai.rate_limiter import retry_async
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text, clean_value


logger = logging.getLogger(__name__)
HUNTER_API = "https://api.hunter.how/search"
HUNTER_FIELDS = "ip,port,domain,protocol,transport_protocol,web_title,country,province,city,url,asn,as_org,as_name,status_code,cert,os,header,header_server,banner,product,updated_at"
HUNTER_KEY_ENV_NAMES = ("HUNTER_API_KEY", "QAX_HUNTER_API_KEY", "HUNTER_KEY", "HUNTER_TOKEN")
HUNTER_KEY_HINT = " / ".join(HUNTER_KEY_ENV_NAMES)


def _hunter_api_key_from_env() -> str | None:
    for name in HUNTER_KEY_ENV_NAMES:
        value = os.getenv(name)
        if value and value.strip():
            return value.strip()
    return None


def is_hunter_configured() -> bool:
    """Return whether the local 奇安信鹰图 / Hunter API credential is available."""
    return _hunter_api_key_from_env() is not None


def get_hunter_api_key() -> str:
    """Read the 奇安信鹰图 / Hunter API key from the environment."""
    key = _hunter_api_key_from_env()
    if not key:
        raise RuntimeError(f"奇安信鹰图 / Hunter 未配置 {HUNTER_KEY_HINT}")
    return key


def hunter_search(
    query: str,
    size: int = 100,
    page: int = 1,
    start_time: str | None = None,
    end_time: str | None = None,
    settings: Settings | None = None,
) -> List[Asset]:
    """Run a synchronous 奇安信鹰图 / Hunter API query and parse it into Asset objects."""
    settings = settings or Settings.from_env()
    try:
        key = get_hunter_api_key()
    except RuntimeError:
        logger.info("奇安信鹰图 / Hunter 未配置 %s，已跳过 Hunter 查询", HUNTER_KEY_HINT)
        return []
    try:
        import httpx
    except ImportError:
        logger.warning("未安装 httpx，已跳过奇安信鹰图 / Hunter 查询")
        return []

    params = _params(query, key, size=size, page=page, start_time=start_time, end_time=end_time)
    try:
        with httpx.Client(timeout=settings.timeout, headers={"User-Agent": settings.user_agent}, proxy=httpx_proxy_for("hunter")) as client:
            response = client.get(HUNTER_API, params=params)
            response.raise_for_status()
            data = response.json()
    except Exception as exc:  # noqa: BLE001
        logger.warning("奇安信鹰图 / Hunter 查询失败：%s", exc.__class__.__name__)
        return []
    return _parse_hunter_results(data, query=query)


async def async_hunter_search(
    query: str,
    size: int = 100,
    page: int = 1,
    start_time: str | None = None,
    end_time: str | None = None,
    settings: Settings | None = None,
    timeout: float | None = None,
    retry: int | None = None,
    backoff: float | None = None,
) -> List[Asset]:
    """Run an async 奇安信鹰图 / Hunter API query."""
    settings = settings or Settings.from_env()
    try:
        key = get_hunter_api_key()
    except RuntimeError:
        logger.info("奇安信鹰图 / Hunter 未配置 %s，已跳过 Hunter 查询", HUNTER_KEY_HINT)
        return []
    try:
        import httpx
    except ImportError:
        logger.warning("未安装 httpx，已跳过异步奇安信鹰图 / Hunter 查询")
        return []

    params = _params(query, key, size=size, page=page, start_time=start_time, end_time=end_time)

    async def _request() -> Dict[str, Any]:
        async with httpx.AsyncClient(
            timeout=timeout or settings.timeout,
            headers={"User-Agent": settings.user_agent},
            proxy=httpx_proxy_for("hunter"),
        ) as client:
            response = await client.get(HUNTER_API, params=params)
            response.raise_for_status()
            return response.json()

    try:
        data = await retry_async(
            _request,
            retry if retry is not None else settings.default_retries,
            backoff if backoff is not None else settings.default_backoff,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("奇安信鹰图 / Hunter 查询失败：%s", exc.__class__.__name__)
        return []
    return _parse_hunter_results(data, query=query)


def _params(
    query: str,
    key: str,
    size: int,
    page: int,
    start_time: str | None,
    end_time: str | None,
) -> dict[str, Any]:
    start, end = _date_range(start_time, end_time)
    return {
        "api-key": key,
        "query": base64.urlsafe_b64encode(query.encode("utf-8")).decode("ascii"),
        "page": max(1, int(page or 1)),
        "page_size": _page_size(size),
        "start_time": start,
        "end_time": end,
        "fields": HUNTER_FIELDS,
    }


def _date_range(start_time: str | None, end_time: str | None) -> tuple[str, str]:
    end = end_time or datetime.now(timezone.utc).date().isoformat()
    start = start_time or (datetime.now(timezone.utc).date() - timedelta(days=365)).isoformat()
    return start, end


def _page_size(size: int) -> int:
    value = max(1, int(size or 10))
    for allowed in (10, 20, 50, 100, 1000):
        if value <= allowed:
            return allowed
    return 1000


def _parse_hunter_results(data: Dict[str, Any], query: str) -> List[Asset]:
    """Convert a 奇安信鹰图 / Hunter API response into Asset objects."""
    if data.get("code") not in (200, "200", 0, "0", None):
        logger.warning("奇安信鹰图 / Hunter 查询返回错误响应")
        return []
    records = data.get("data") or []
    if isinstance(records, dict):
        records = records.get("list") or records.get("items") or records.get("data") or []

    assets: List[Asset] = []
    for row in records:
        if not isinstance(row, dict):
            continue
        asset_value = _asset_value(row)
        if not asset_value:
            continue
        assets.append(
            Asset(
                asset=asset_value,
                asset_type=_asset_type(asset_value),
                source="hunter",
                raw={
                    "query": query,
                    "ip": row.get("ip"),
                    "port": row.get("port"),
                    "protocol": row.get("protocol"),
                },
                confidence=0.76,
                metadata=_metadata(row),
            )
        )
    return assets


def _asset_value(item: dict[str, Any]) -> str:
    url = str(item.get("url") or "").strip()
    if url:
        return url
    host = str(item.get("domain") or item.get("ip") or "").strip()
    if not host:
        return ""
    port = str(item.get("port") or "").strip()
    protocol = str(item.get("protocol") or "").strip().lower()
    if protocol in {"http", "https"}:
        return f"{protocol}://{_host_with_port(host, port, protocol)}"
    if port == "443":
        return f"https://{_host_with_port(host, port, 'https')}"
    if port == "80":
        return f"http://{_host_with_port(host, port, 'http')}"
    return host


def _host_with_port(host: str, port: str, protocol: str) -> str:
    if not port or (protocol == "http" and port == "80") or (protocol == "https" and port == "443"):
        return host
    return f"{host}:{port}"


def _asset_type(value: str) -> str:
    if value.startswith(("http://", "https://")):
        return "url"
    host = (urlparse(value).hostname or value).split(":", 1)[0]
    try:
        ipaddress.ip_address(host)
        return "ip"
    except ValueError:
        return "domain" if "." in host else "unknown"


def _metadata(item: dict[str, Any]) -> dict[str, Any]:
    product = item.get("product")
    if isinstance(product, list):
        product = [p for p in product if isinstance(p, dict)]
    return clean_value(
        {
            "title": clean_text(item.get("web_title")),
            "status_code": item.get("status_code"),
            "server": item.get("header_server"),
            "ip": item.get("ip"),
            "port": item.get("port"),
            "protocol": item.get("protocol"),
            "transport_protocol": item.get("transport_protocol"),
            "country": item.get("country"),
            "province": item.get("province"),
            "city": item.get("city"),
            "asn": item.get("asn"),
            "as_org": item.get("as_org"),
            "as_name": item.get("as_name"),
            "os": item.get("os"),
            "product": product,
            "updated_at": item.get("updated_at"),
            "banner": item.get("banner"),
            "cert": item.get("cert"),
        }
    )
