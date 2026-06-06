"""奇安信鹰图 hunter arr[] 记录 -> 统一 Asset。

按 docs/API.md 的 hunter 派生映射抽取。注意 server 取 header_server；证书 SAN 从
ssl_certificate 文本解析；归属取 company/number（备案陷阱见 docs/API.md：反代子域归属
不可靠，最终内外判定由后续 WebVPN 折叠按反解域名定）。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from osint_ai.normalizers.base import build_normalized_asset
from osint_ai.schemas import Asset


def _uniq(items: List[Any]) -> List[Any]:
    out: List[Any] = []
    seen: set = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _cert_sans_from_text(text: Any) -> List[str]:
    """从 hunter 证书全文中解析 SAN（形如 `- DNS: *.vpn.jssvc.edu.cn`）。"""
    if not text:
        return []
    return _uniq(re.findall(r"DNS:\s*([^\s,]+)", str(text)))


def normalize_hunter(record: Dict[str, Any]) -> Asset:
    """把单条 hunter arr 记录归一为统一 Asset。"""
    derived: Dict[str, Any] = {
        "host": record.get("domain") or record.get("ip"),
        "ip": record.get("ip"),
        "port": record.get("port"),
        "protocol": record.get("protocol") or record.get("base_protocol"),
        "url": record.get("url"),
        "title": record.get("web_title"),
        "status_code": record.get("status_code"),
        "server": record.get("header_server"),
        "component": record.get("component"),
        "os": record.get("os"),
        "owner_unit": record.get("company"),
        "icp": record.get("number"),
        "org": record.get("as_org"),
        "asname": record.get("as_org"),
        "isp": record.get("isp"),
        "country": record.get("country"),
        "province": record.get("province"),
        "city": record.get("city"),
        "cert_sans": _cert_sans_from_text(record.get("ssl_certificate")),
        "last_seen": record.get("updated_at"),
    }
    return build_normalized_asset("hunter", derived, record)


def normalize_hunter_results(data: Dict[str, Any]) -> List[Asset]:
    """把 hunter 响应（data.arr 列表）归一为 Asset 列表。"""
    body = data.get("data") if isinstance(data, dict) else None
    arr = body.get("arr") if isinstance(body, dict) else data
    if not isinstance(arr, list):
        return []
    return [normalize_hunter(rec) for rec in arr if isinstance(rec, dict)]
