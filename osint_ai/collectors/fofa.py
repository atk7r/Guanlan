"""FOFA 资产搜索采集器。

凭证只在本 collector 内部按需读取，仅用于发起请求；不会写入日志、
返回结果或报告。对外统一返回 Asset 对象。
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import time
from typing import Any, Dict, List
from urllib import parse, request
from urllib.error import HTTPError, URLError

from osint_ai.config import Settings
from osint_ai.normalizers.base import truncate_record
from osint_ai.rate_limiter import retry_async
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text, decode_bytes

# 请求并解析的 FOFA fields（顺序即 results 行的列顺序）。覆盖 normalize_fofa_record
# 所需的归属/证书/CDN/favicon 派生字段，source_record 按此对齐成完整字段名 dict。
_FOFA_FIELDS = [
    "host", "ip", "port", "protocol", "domain",
    "title", "server", "product", "product_category", "version",
    "icp", "as_organization", "as_number",
    "cname", "cname_domain", "certs_subject_cn", "icon_hash",
    "country_name", "region", "city", "os", "lastupdatetime",
]
_PAGE_DELAY = 0.5  # 翻页请求间隔（秒），避免触发平台限流


logger = logging.getLogger(__name__)
FOFA_API = "https://fofa.info/api/v1/search/all"


def _resolve_max_pages(max_pages: int | None, settings: Settings) -> int:
    """解析翻页深度：显式 max_pages 优先，否则取 settings.max_pages，下限 1。"""
    if max_pages is not None:
        return max(1, int(max_pages))
    return max(1, int(getattr(settings, "max_pages", 1) or 1))


def _fofa_params(query: str, size: int, page: int, email: str, key: str) -> Dict[str, Any]:
    qbase64 = base64.b64encode(query.encode("utf-8")).decode("ascii")
    return {
        "email": email,
        "key": key,
        "qbase64": qbase64,
        "size": size,
        "page": page,
        "fields": ",".join(_FOFA_FIELDS),
    }


def is_fofa_configured() -> bool:
    """判断 FOFA 查询所需本地凭证是否可用。"""
    return bool(os.getenv("FOFA_EMAIL") and os.getenv("FOFA_KEY"))


def _fofa_credentials() -> tuple[str | None, str | None]:
    return os.getenv("FOFA_EMAIL"), os.getenv("FOFA_KEY")


def _fofa_fetch_page(query: str, size: int, page: int, email: str, key: str, settings: Settings) -> Dict[str, Any] | None:
    """请求单页 FOFA 结果，返回 data dict；失败或 error 响应返回 None。"""
    url = f"{FOFA_API}?{parse.urlencode(_fofa_params(query, size, page, email, key))}"
    req = request.Request(url, headers={"User-Agent": settings.user_agent}, method="GET")
    try:
        with request.urlopen(req, timeout=settings.timeout) as response:
            data = json.loads(decode_bytes(response.read(), "utf-8"))
    except (HTTPError, URLError, TimeoutError) as exc:
        logger.warning("FOFA 查询失败：%s", exc.__class__.__name__)
        return None
    except (ValueError, json.JSONDecodeError):
        logger.warning("FOFA 查询返回了无效 JSON")
        return None
    if data.get("error"):
        logger.warning("FOFA 查询返回错误响应")
        return None
    return data


def fofa_search(query: str, size: int = 100, settings: Settings | None = None, max_pages: int | None = None) -> List[Asset]:
    """同步执行 FOFA 查询并翻页，解析为统一资产列表。

    最多翻 `max_pages`（默认取 settings.max_pages）页，每页 size 条；某页结果不足
    size 即提前停止（没有更多数据）。跨页重复由后续 canonical_key 合并去重，本层不去重。
    """
    settings = settings or Settings.from_env()
    email, key = _fofa_credentials()
    if not email or not key:
        logger.info("FOFA 未配置 FOFA_EMAIL 或 FOFA_KEY，已跳过 FOFA 查询")
        return []

    pages = _resolve_max_pages(max_pages, settings)
    assets: List[Asset] = []
    for page in range(1, pages + 1):
        if page > 1:
            time.sleep(_PAGE_DELAY)
        data = _fofa_fetch_page(query, size, page, email, key, settings)
        if data is None:
            break
        page_assets = _parse_fofa_results(data, query)
        assets.extend(page_assets)
        if len(page_assets) < size:
            break
    return assets


def _parse_fofa_results(data: Dict[str, Any], query: str) -> List[Asset]:
    """把 FOFA API 响应转换为 Asset 列表。

    按 `_FOFA_FIELDS` 把每行对齐成完整字段名 dict 存入 source_record，下游
    normalize_fofa_record 从中抽取证书/备案/CDN/favicon 等派生字段。
    """
    assets: List[Asset] = []
    for row in data.get("results") or []:
        if not isinstance(row, list):
            continue
        record = dict(zip(_FOFA_FIELDS, row))
        ip = record.get("ip")
        port = record.get("port")
        protocol = record.get("protocol")
        asset_value = str(record.get("host") or "").strip()
        if not asset_value and ip:
            scheme = "https" if str(port) == "443" or protocol == "https" else "http"
            asset_value = f"{scheme}://{ip}:{port}" if port else str(ip)
        if not asset_value:
            continue
        asset_type = "url" if asset_value.startswith(("http://", "https://")) else "domain"
        assets.append(
            Asset(
                asset=asset_value,
                asset_type=asset_type,
                source="fofa",
                raw={"query": query, "ip": ip, "port": port, "protocol": protocol,
                     "source_record": truncate_record(record)},
                confidence=0.8,
                metadata={"title": clean_text(record.get("title")), "server": clean_text(record.get("server")),
                          "ip": ip, "port": port, "protocol": protocol},
            )
        )
    return assets


async def async_fofa_search(
    query: str,
    size: int = 100,
    settings: Settings | None = None,
    timeout: float | None = None,
    retry: int | None = None,
    backoff: float | None = None,
    max_pages: int | None = None,
) -> List[Asset]:
    """异步 FOFA 查询并翻页；优先使用 httpx，缺失时跳过。停止条件同 fofa_search。"""
    settings = settings or Settings.from_env()
    email, key = _fofa_credentials()
    if not email or not key:
        logger.info("FOFA 未配置 FOFA_EMAIL 或 FOFA_KEY，已跳过 FOFA 查询")
        return []
    try:
        import httpx
    except ImportError:
        logger.warning("未安装 httpx，已跳过异步 FOFA 查询")
        return []

    pages = _resolve_max_pages(max_pages, settings)
    assets: List[Asset] = []
    for page in range(1, pages + 1):
        if page > 1:
            await asyncio.sleep(_PAGE_DELAY)
        params = _fofa_params(query, size, page, email, key)

        async def _request() -> Dict[str, Any]:
            async with httpx.AsyncClient(timeout=timeout or settings.timeout, headers={"User-Agent": settings.user_agent}) as client:
                response = await client.get(FOFA_API, params=params)
                response.raise_for_status()
                return response.json()

        try:
            data = await retry_async(_request, retry if retry is not None else settings.default_retries, backoff if backoff is not None else settings.default_backoff)
        except Exception as exc:  # noqa: BLE001
            logger.warning("FOFA 查询失败：%s", exc.__class__.__name__)
            break
        if data.get("error"):
            logger.warning("FOFA 查询返回错误响应")
            break
        page_assets = _parse_fofa_results(data, query)
        assets.extend(page_assets)
        if len(page_assets) < size:
            break
    return assets
