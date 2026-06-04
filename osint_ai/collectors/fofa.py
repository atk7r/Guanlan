"""FOFA 资产搜索采集器。

凭证只在本 collector 内部按需读取，仅用于发起请求；不会写入日志、
返回结果或报告。对外统一返回 Asset 对象。
"""

from __future__ import annotations

import base64
import json
import logging
import os
from typing import Any, Dict, List
from urllib import parse, request
from urllib.error import HTTPError, URLError

from osint_ai.config import Settings
from osint_ai.normalizers.base import truncate_record
from osint_ai.rate_limiter import retry_async
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text, decode_bytes

# 当前 FOFA 解析按固定 6 字段解包；source_record 按此对齐成字段名 dict
_FOFA_PARSE_FIELDS = ["host", "ip", "port", "protocol", "title", "server"]


logger = logging.getLogger(__name__)
FOFA_API = "https://fofa.info/api/v1/search/all"


def is_fofa_configured() -> bool:
    """判断 FOFA 查询所需本地凭证是否可用。"""
    return bool(os.getenv("FOFA_EMAIL") and os.getenv("FOFA_KEY"))


def _fofa_credentials() -> tuple[str | None, str | None]:
    return os.getenv("FOFA_EMAIL"), os.getenv("FOFA_KEY")


def fofa_search(query: str, size: int = 100, settings: Settings | None = None) -> List[Asset]:
    """同步执行 FOFA 查询，并解析为统一资产列表。"""
    settings = settings or Settings.from_env()
    email, key = _fofa_credentials()
    if not email or not key:
        logger.info("FOFA 未配置 FOFA_EMAIL 或 FOFA_KEY，已跳过 FOFA 查询")
        return []

    qbase64 = base64.b64encode(query.encode("utf-8")).decode("ascii")
    params = {
        "email": email,
        "key": key,
        "qbase64": qbase64,
        "size": size,
        "fields": "host,ip,port,protocol,title,server",
    }
    url = f"{FOFA_API}?{parse.urlencode(params)}"
    req = request.Request(url, headers={"User-Agent": settings.user_agent}, method="GET")
    try:
        with request.urlopen(req, timeout=settings.timeout) as response:
            data = json.loads(decode_bytes(response.read(), "utf-8"))
    except (HTTPError, URLError, TimeoutError) as exc:
        logger.warning("FOFA 查询失败：%s", exc.__class__.__name__)
        return []
    except (ValueError, json.JSONDecodeError):
        logger.warning("FOFA 查询返回了无效 JSON")
        return []

    if data.get("error"):
        logger.warning("FOFA 查询返回错误响应")
        return []

    assets: List[Asset] = []
    for row in data.get("results") or []:
        if not isinstance(row, list):
            continue
        host, ip, port, protocol, title, server = (row + [None] * 6)[:6]
        asset_value = str(host or "").strip()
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
                     "source_record": truncate_record(dict(zip(_FOFA_PARSE_FIELDS, row)))},
                confidence=0.8,
                metadata={"title": clean_text(title), "server": clean_text(server), "ip": ip, "port": port, "protocol": protocol},
            )
        )
    return assets


def _parse_fofa_results(data: Dict[str, Any], query: str) -> List[Asset]:
    """把 FOFA API 响应转换为 Asset 列表。"""
    assets: List[Asset] = []
    for row in data.get("results") or []:
        if not isinstance(row, list):
            continue
        host, ip, port, protocol, title, server = (row + [None] * 6)[:6]
        asset_value = str(host or "").strip()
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
                     "source_record": truncate_record(dict(zip(_FOFA_PARSE_FIELDS, row)))},
                confidence=0.8,
                metadata={"title": clean_text(title), "server": clean_text(server), "ip": ip, "port": port, "protocol": protocol},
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
) -> List[Asset]:
    """异步 FOFA 查询；优先使用 httpx，缺失时回退到同步实现。"""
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

    qbase64 = base64.b64encode(query.encode("utf-8")).decode("ascii")
    params = {
        "email": email,
        "key": key,
        "qbase64": qbase64,
        "size": size,
        "fields": "host,ip,port,protocol,title,server",
    }

    async def _request() -> Dict[str, Any]:
        async with httpx.AsyncClient(timeout=timeout or settings.timeout, headers={"User-Agent": settings.user_agent}) as client:
            response = await client.get(FOFA_API, params=params)
            response.raise_for_status()
            return response.json()

    try:
        data = await retry_async(_request, retry if retry is not None else settings.default_retries, backoff if backoff is not None else settings.default_backoff)
    except Exception as exc:  # noqa: BLE001
        logger.warning("FOFA 查询失败：%s", exc.__class__.__name__)
        return []
    if data.get("error"):
        logger.warning("FOFA 查询返回错误响应")
        return []
    return _parse_fofa_results(data, query)
