"""奇安信鹰图 Hunter asset search collector.

奇安信鹰图开放接口为 GET https://hunter.qianxin.com/openApi/search。查询语句
通过 `search` 参数以 URL 安全 Base64 编码传入，API key 通过 `api-key` 查询参数
传入。可选的 SOCKS5 代理只作用于本采集器。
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
from osint_ai.normalizers.base import truncate_record
from osint_ai.proxy import httpx_proxy_for
from osint_ai.rate_limiter import retry_async
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text, clean_value


logger = logging.getLogger(__name__)
HUNTER_API = "https://hunter.qianxin.com/openApi/search"
# 奇安信鹰图 openApi 返回固定字段，无 fields 请求参数；is_web=3 表示 web + 非 web 全部资产。
HUNTER_IS_WEB = 3
HUNTER_KEY_ENV_NAMES = ("QIANXIN_HUNTER_API_KEY", "QAX_HUNTER_API_KEY", "QIANXIN_HUNTER_KEY")
HUNTER_KEY_HINT = " / ".join(HUNTER_KEY_ENV_NAMES)


def _hunter_api_key_from_env() -> str | None:
    for name in HUNTER_KEY_ENV_NAMES:
        value = os.getenv(name)
        if value and value.strip():
            return value.strip()
    return None


def is_hunter_configured() -> bool:
    """Return whether the local 奇安信鹰图 Hunter API credential is available."""
    return _hunter_api_key_from_env() is not None


def get_hunter_api_key() -> str:
    """Read the 奇安信鹰图 Hunter API key from the environment."""
    key = _hunter_api_key_from_env()
    if not key:
        raise RuntimeError(f"奇安信鹰图 Hunter 未配置 {HUNTER_KEY_HINT}")
    return key


def hunter_search(
    query: str,
    size: int = 100,
    page: int = 1,
    start_time: str | None = None,
    end_time: str | None = None,
    settings: Settings | None = None,
) -> List[Asset]:
    """Run a synchronous 奇安信鹰图 Hunter API query and parse it into Asset objects."""
    settings = settings or Settings.from_env()
    try:
        key = get_hunter_api_key()
    except RuntimeError:
        logger.info("奇安信鹰图 Hunter 未配置 %s，已跳过 Hunter 查询", HUNTER_KEY_HINT)
        return []
    try:
        import httpx
    except ImportError:
        logger.warning("未安装 httpx，已跳过奇安信鹰图 Hunter 查询")
        return []

    params = _params(query, key, size=size, page=page, start_time=start_time, end_time=end_time)
    try:
        with httpx.Client(timeout=settings.timeout, headers={"User-Agent": settings.user_agent}, proxy=httpx_proxy_for("hunter")) as client:
            response = client.get(HUNTER_API, params=params)
            response.raise_for_status()
            data = response.json()
    except Exception as exc:  # noqa: BLE001
        logger.warning("奇安信鹰图 Hunter 查询失败：%s", exc.__class__.__name__)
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
    """Run an async 奇安信鹰图 Hunter API query."""
    settings = settings or Settings.from_env()
    try:
        key = get_hunter_api_key()
    except RuntimeError:
        logger.info("奇安信鹰图 Hunter 未配置 %s，已跳过 Hunter 查询", HUNTER_KEY_HINT)
        return []
    try:
        import httpx
    except ImportError:
        logger.warning("未安装 httpx，已跳过异步奇安信鹰图 Hunter 查询")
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
        logger.warning("奇安信鹰图 Hunter 查询失败：%s", exc.__class__.__name__)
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
    params: dict[str, Any] = {
        "api-key": key,
        "search": base64.urlsafe_b64encode(query.encode("utf-8")).decode("ascii"),
        "page": max(1, int(page or 1)),
        "page_size": _page_size(size),
        "is_web": HUNTER_IS_WEB,
    }
    if start:
        params["start_time"] = start
    if end:
        params["end_time"] = end
    return params


def _date_range(start_time: str | None, end_time: str | None) -> tuple[str, str]:
    today = datetime.now(timezone.utc)
    end = _normalize_time(end_time, end=True) if end_time else today.strftime("%Y-%m-%d 23:59:59")
    start = _normalize_time(start_time) if start_time else (today - timedelta(days=365)).strftime("%Y-%m-%d 00:00:00")
    return start, end


def _normalize_time(value: str, end: bool = False) -> str:
    """奇安信鹰图要求 `YYYY-MM-DD HH:MM:SS`；仅传日期时补全时分秒。"""
    value = value.strip()
    if len(value) == 10:
        return f"{value} {'23:59:59' if end else '00:00:00'}"
    return value


def _page_size(size: int) -> int:
    value = max(1, int(size or 10))
    for allowed in (10, 20, 50, 100):
        if value <= allowed:
            return allowed
    return 100


def _parse_hunter_results(data: Dict[str, Any], query: str) -> List[Asset]:
    """Convert a 奇安信鹰图 Hunter API response into Asset objects."""
    if data.get("code") not in (200, "200", 0, "0", None):
        logger.warning("奇安信鹰图 Hunter 查询返回错误响应")
        return []
    records = data.get("data") or []
    if isinstance(records, dict):
        records = records.get("arr") or records.get("list") or records.get("items") or []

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
                    "source_record": truncate_record(row),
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
    component = item.get("component")
    if isinstance(component, list):
        component = [c for c in component if isinstance(c, (dict, str))]
    return clean_value(
        {
            "title": clean_text(item.get("web_title")),
            "status_code": item.get("status_code"),
            "ip": item.get("ip"),
            "port": item.get("port"),
            "domain": item.get("domain"),
            "protocol": item.get("protocol"),
            "base_protocol": item.get("base_protocol"),
            "country": item.get("country"),
            "province": item.get("province"),
            "city": item.get("city"),
            "isp": item.get("isp"),
            "as_org": item.get("as_org"),
            "os": item.get("os"),
            "company": clean_text(item.get("company")),
            "number": item.get("number"),
            "component": component,
            "is_risk": item.get("is_risk"),
            "updated_at": item.get("updated_at"),
        }
    )
