"""Quake 资产搜索采集器。

本模块是 Quake 凭证的唯一读取位置。凭证在请求前动态读取，只用于构造
请求头，不会打印、记录、返回或写入任何输出文件。
"""

from __future__ import annotations

import asyncio
import logging
import json
import os
import time
from typing import Any, Dict, List
from urllib import request
from urllib.error import HTTPError, URLError

from osint_ai.config import Settings
from osint_ai.normalizers.base import truncate_record
from osint_ai.rate_limiter import retry_async
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_value, decode_bytes


logger = logging.getLogger(__name__)
QUAKE_API = "https://quake.360.net/api/v3/search/quake_service"
_PAGE_DELAY = 0.5  # 翻页请求间隔（秒），避免触发平台限流


def _resolve_max_pages(max_pages: int | None, settings: Settings) -> int:
    """解析翻页深度：显式 max_pages 优先，否则取 settings.max_pages，下限 1。"""
    if max_pages is not None:
        return max(1, int(max_pages))
    return max(1, int(getattr(settings, "max_pages", 1) or 1))


def _quake_fetch_page(query: str, size: int, start: int, token: str, settings: Settings) -> Dict[str, Any] | None:
    """请求单页 Quake 结果，返回 data dict；失败返回 None。"""
    payload: Dict[str, Any] = {"query": query, "size": size, "start": start}
    body = json.dumps(payload).encode("utf-8")
    req = request.Request(
        QUAKE_API,
        data=body,
        headers={"X-QuakeToken": token, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with request.urlopen(req, timeout=settings.timeout) as response:
            return json.loads(decode_bytes(response.read(), "utf-8"))
    except (HTTPError, URLError, TimeoutError) as exc:
        logger.warning("Quake 查询失败：%s", exc.__class__.__name__)
        return None
    except (ValueError, json.JSONDecodeError):
        logger.warning("Quake 查询返回了无效 JSON")
        return None


def is_quake_configured() -> bool:
    """判断本地是否配置了 Quake 查询凭证。"""
    return bool(os.getenv("QUAKE_TOKEN"))


def get_quake_token() -> str:
    """动态读取 Quake 凭证；未配置时抛出中文错误。"""
    token = os.getenv("QUAKE_TOKEN")
    if not token:
        raise RuntimeError("Quake 未配置 QUAKE_TOKEN")
    return token


def quake_search(query: str, size: int = 100, start: int = 0, settings: Settings | None = None, max_pages: int | None = None) -> List[Asset]:
    """同步执行 Quake 查询并翻页，解析为统一资产列表。

    从 `start` 起按 size 偏移翻页，最多翻 `max_pages`（默认取 settings.max_pages）页；
    某页结果不足 size 即提前停止。跨页重复由后续 canonical_key 合并去重，本层不去重。
    """
    settings = settings or Settings.from_env()
    try:
        token = get_quake_token()
    except RuntimeError:
        logger.info("Quake 未配置 QUAKE_TOKEN，已跳过 Quake 查询")
        return []
    logger.info("Quake 凭证已检测到，开始查询")

    pages = _resolve_max_pages(max_pages, settings)
    assets: List[Asset] = []
    for page in range(pages):
        if page > 0:
            time.sleep(_PAGE_DELAY)
        data = _quake_fetch_page(query, size, start + page * size, token, settings)
        if data is None:
            break
        page_assets = _parse_quake_results(data, query)
        assets.extend(page_assets)
        if len(page_assets) < size:
            break
    return assets


def _parse_quake_results(data: Dict[str, Any], query: str) -> List[Asset]:
    """把 Quake API 响应转换为 Asset 列表。"""
    records = data.get("data") or []
    if isinstance(records, dict):
        records = records.get("data") or records.get("items") or []
    assets: List[Asset] = []
    for row in records:
        if not isinstance(row, dict):
            continue
        service = row.get("service") or {}
        http = service.get("http") or row.get("http") or {}
        host = row.get("host") or row.get("ip") or service.get("host")
        port = row.get("port") or service.get("port")
        url = http.get("url") or row.get("url")
        if not url and host and port:
            scheme = "https" if str(port) == "443" else "http"
            url = f"{scheme}://{host}:{port}"
        if url:
            assets.append(
                Asset(
                    asset=str(url),
                    asset_type="url",
                    source="quake",
                    raw={"query": query, "host": host, "port": port, "source_record": truncate_record(row)},
                    confidence=0.8,
                    metadata=clean_value(
                        {
                            "port": port,
                            "protocol": service.get("name"),
                            "title": http.get("title"),
                            "status_code": http.get("status_code"),
                            "server": (http.get("headers") or {}).get("server") if isinstance(http.get("headers"), dict) else None,
                            "headers": http.get("headers") if isinstance(http.get("headers"), dict) else None,
                            "ip": row.get("ip"),
                            "organization": row.get("org") or row.get("organization"),
                            "banner": http.get("html_hash") or row.get("banner"),
                        }
                    ),
                )
            )
        elif host:
            assets.append(
                Asset(
                    asset=str(host),
                    asset_type="ip" if str(host).replace(".", "").isdigit() else "domain",
                    source="quake",
                    raw={"query": query, "port": port, "source_record": truncate_record(row)},
                    confidence=0.7,
                    metadata={"port": port, "protocol": service.get("name")},
                )
            )
    return assets


async def async_quake_search(
    query: str,
    size: int = 100,
    start: int = 0,
    settings: Settings | None = None,
    timeout: float | None = None,
    retry: int | None = None,
    backoff: float | None = None,
    max_pages: int | None = None,
) -> List[Asset]:
    """异步 Quake 查询并翻页；请求时动态读取凭证。停止条件同 quake_search。"""
    settings = settings or Settings.from_env()
    try:
        token = get_quake_token()
    except RuntimeError:
        logger.info("Quake 未配置 QUAKE_TOKEN，已跳过 Quake 查询")
        return []
    logger.info("Quake 凭证已检测到，开始查询")
    try:
        import httpx
    except ImportError:
        logger.warning("未安装 httpx，已跳过异步 Quake 查询")
        return []

    pages = _resolve_max_pages(max_pages, settings)
    assets: List[Asset] = []
    for page in range(pages):
        if page > 0:
            await asyncio.sleep(_PAGE_DELAY)
        payload: Dict[str, Any] = {"query": query, "size": size, "start": start + page * size}

        async def _request() -> Dict[str, Any]:
            headers = {"X-QuakeToken": get_quake_token(), "Content-Type": "application/json"}
            async with httpx.AsyncClient(timeout=timeout or settings.timeout, headers=headers) as client:
                response = await client.post(QUAKE_API, json=payload)
                response.raise_for_status()
                return response.json()

        try:
            data = await retry_async(_request, retry if retry is not None else settings.default_retries, backoff if backoff is not None else settings.default_backoff)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Quake 查询失败：%s", exc.__class__.__name__)
            break
        page_assets = _parse_quake_results(data, query)
        assets.extend(page_assets)
        if len(page_assets) < size:
            break
    return assets
