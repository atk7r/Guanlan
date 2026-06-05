"""0.zone (零零信安) asset search collector.

The API key is read only when a request is made and is never returned in
collector output. 0.zone's public API docs show the generic data endpoint as
POST https://0.zone/api/data/ with JSON fields query, query_type, page or
next, pagesize, and zone_key_id.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
from typing import Any, Dict, List
from urllib import request
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse

from osint_ai.config import Settings
from osint_ai.rate_limiter import retry_async
from osint_ai.normalizers.base import truncate_record
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text, clean_value, decode_bytes


logger = logging.getLogger(__name__)
ZEROZONE_API = "https://0.zone/api/data/"
DEFAULT_QUERY_TYPE = "site"


def is_zerozone_configured() -> bool:
    """Return whether the local 0.zone API credential is available."""
    return bool(os.getenv("ZEROZONE_KEY_ID"))


def get_zerozone_key_id() -> str:
    """Read the 0.zone API key from the environment."""
    key = os.getenv("ZEROZONE_KEY_ID")
    if not key:
        raise RuntimeError("0.zone 未配置 ZEROZONE_KEY_ID")
    return key


def zerozone_search(
    query: str,
    query_type: str = DEFAULT_QUERY_TYPE,
    size: int = 100,
    page: int = 1,
    settings: Settings | None = None,
) -> List[Asset]:
    """Run a synchronous 0.zone API query and parse it into Asset objects."""
    settings = settings or Settings.from_env()
    try:
        key_id = get_zerozone_key_id()
    except RuntimeError:
        logger.info("0.zone 未配置 ZEROZONE_KEY_ID，已跳过零零信安查询")
        return []

    payload = _payload(query, query_type=query_type, size=size, page=page, key_id=key_id)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = request.Request(
        ZEROZONE_API,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": settings.user_agent},
        method="POST",
    )
    try:
        with request.urlopen(req, timeout=settings.timeout) as response:
            data = json.loads(decode_bytes(response.read(), "utf-8"))
    except (HTTPError, URLError, TimeoutError) as exc:
        logger.warning("0.zone 查询失败：%s", exc.__class__.__name__)
        return []
    except (ValueError, json.JSONDecodeError):
        logger.warning("0.zone 查询返回了无效 JSON")
        return []
    return _parse_zerozone_results(data, query=query, query_type=query_type)


async def async_zerozone_search(
    query: str,
    query_type: str = DEFAULT_QUERY_TYPE,
    size: int = 100,
    page: int = 1,
    settings: Settings | None = None,
    timeout: float | None = None,
    retry: int | None = None,
    backoff: float | None = None,
) -> List[Asset]:
    """Run an async 0.zone API query."""
    settings = settings or Settings.from_env()
    try:
        key_id = get_zerozone_key_id()
    except RuntimeError:
        logger.info("0.zone 未配置 ZEROZONE_KEY_ID，已跳过零零信安查询")
        return []
    try:
        import httpx
    except ImportError:
        logger.warning("未安装 httpx，已跳过异步 0.zone 查询")
        return []

    payload = _payload(query, query_type=query_type, size=size, page=page, key_id=key_id)

    async def _request() -> Dict[str, Any]:
        async with httpx.AsyncClient(timeout=timeout or settings.timeout, headers={"User-Agent": settings.user_agent}) as client:
            response = await client.post(ZEROZONE_API, json=payload)
            response.raise_for_status()
            return response.json()

    try:
        data = await retry_async(
            _request,
            retry if retry is not None else settings.default_retries,
            backoff if backoff is not None else settings.default_backoff,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("0.zone 查询失败：%s", exc.__class__.__name__)
        return []
    return _parse_zerozone_results(data, query=query, query_type=query_type)


def _payload(query: str, query_type: str, size: int, page: int, key_id: str) -> dict[str, Any]:
    return {
        "query": query,
        "query_type": (query_type or DEFAULT_QUERY_TYPE).strip().lower(),
        "page": max(1, int(page or 1)),
        "pagesize": max(1, min(int(size or 100), 100)),
        "zone_key_id": key_id,
    }


def _parse_zerozone_results(data: Dict[str, Any], query: str, query_type: str = DEFAULT_QUERY_TYPE) -> List[Asset]:
    """Convert a 0.zone API response into Asset objects."""
    if data.get("code") not in (0, "0", 200, "200", None):
        logger.warning("0.zone 查询返回错误响应")
        return []
    records = data.get("data") or data.get("data_list") or []
    if isinstance(records, dict):
        records = records.get("data") or records.get("data_list") or records.get("items") or []

    assets: List[Asset] = []
    for row in records:
        if not isinstance(row, dict):
            continue
        source = row.get("_source") if isinstance(row.get("_source"), dict) else {}
        item = {**source, **row}
        asset_value = _asset_value(item)
        if not asset_value:
            continue
        asset_type = _asset_type(asset_value)
        assets.append(
            Asset(
                asset=asset_value,
                asset_type=asset_type,
                source="zerozone",
                raw={
                    "query": query,
                    "query_type": query_type,
                    "id": item.get("_id") or row.get("_id"),
                    "sort": row.get("sort"),
                    "source_record": truncate_record(item),
                },
                confidence=0.76,
                metadata=_metadata(item),
            )
        )
    return assets


def _asset_value(item: dict[str, Any]) -> str:
    for key in ("url", "redirect_url"):
        value = str(item.get(key) or "").strip()
        if value:
            return value
    host = str(item.get("hostname") or item.get("host") or item.get("domain") or item.get("subdomain") or item.get("ip") or item.get("ip_addr") or "").strip()
    if not host:
        return ""
    port = str(item.get("port") or "").strip()
    service = str(item.get("service") or "").strip().lower()
    if service in {"http", "https"}:
        return f"{service}://{_host_with_port(host, port, service)}"
    if port in {"80", "443"}:
        service = "https" if port == "443" else "http"
        return f"{service}://{_host_with_port(host, port, service)}"
    return host


def _host_with_port(host: str, port: str, service: str) -> str:
    if not port or (service == "http" and port == "80") or (service == "https" and port == "443"):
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
    return clean_value(
        {
            "title": clean_text(item.get("title")),
            "status_code": item.get("status_code"),
            "server": item.get("server_name") or item.get("service"),
            "component": item.get("component") or item.get("app_name"),
            "ip": item.get("ip") or item.get("ip_addr"),
            "port": item.get("port"),
            "protocol": item.get("service") or item.get("protocol"),
            "os": item.get("os") or item.get("banner_os") or item.get("os_name"),
            "country": item.get("country"),
            "province": item.get("province"),
            "city": item.get("city"),
            "operator": item.get("operator"),
            "company": item.get("company") or item.get("group"),
            "tags": item.get("tags"),
            "beian": item.get("beian"),
            "cname": item.get("cname"),
            "is_cdn": item.get("is_cdn"),
            "risk_score": item.get("risk_score"),
            "timestamp": item.get("timestamp"),
            "explore_timestamp": item.get("explore_timestamp"),
        }
    )
