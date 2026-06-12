"""零零信安 0.zone data[] 记录 -> 统一 Asset。

按 docs/API.md 的 0.zone 派生映射抽取。注意两个坑：
- server_name 是协议(https)不是中间件 -> server 从 banner 的 Server 头解析；
- company 常空 -> 归属优先 ssl_info.subject_org + beian。
产品过滤 "unknown"/空；证书 SAN 从 ssl_info.detail 解析。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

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


def _clean_product(value: Any) -> Optional[str]:
    text = str(value or "").strip()
    return text if text and text.lower() != "unknown" else None


def _server_from_banner(banner: Any) -> Optional[str]:
    """从 banner 的 Server 响应头解析中间件（0.zone server_name 是协议，不可用）。"""
    match = re.search(r"Server:[ \t]*([^\r\n]*)", str(banner or ""))
    if match:
        value = match.group(1).strip()
        return value or None
    return None


def _cert_sans(ssl_info: Dict[str, Any], ssl_hostname: Any) -> List[str]:
    detail = (ssl_info or {}).get("detail")
    sans = _uniq(re.findall(r"DNS:\s*([^\s,]+)", str(detail or "")))
    if sans:
        return sans
    host = str(ssl_hostname or "").strip()
    return [host] if host and not host.startswith("*") else []


def normalize_zerozone(record: Dict[str, Any]) -> Asset:
    """把单条 0.zone data 记录归一为统一 Asset。"""
    ssl_info = record.get("ssl_info") or {}
    icons = record.get("icon_md5_base64") or []

    derived: Dict[str, Any] = {
        "host": record.get("url") or record.get("ip_addr") or record.get("ip"),
        "ip": record.get("ip") or record.get("ip_addr"),
        "port": record.get("port"),
        "protocol": record.get("protocol") or record.get("service"),
        "url": record.get("url"),
        "title": record.get("title"),
        "status_code": record.get("status_code"),
        "server": _server_from_banner(record.get("banner")),
        "products": _uniq(
            [
                _clean_product(record.get("component")),
                _clean_product(record.get("cms")),
                _clean_product(record.get("app_name")),
                _clean_product(record.get("framework_name")),
            ]
        ),
        "os": _clean_product(record.get("os")) or _clean_product(record.get("os_name")),
        "owner_unit": record.get("company") or ssl_info.get("subject_org"),
        "icp": record.get("beian"),
        "cname": _uniq([record.get("cname")]),
        "is_cdn": record.get("is_cdn"),
        "favicon_hash": _uniq([icon.get("md5") for icon in icons if isinstance(icon, dict)]),
        "cert_sans": _cert_sans(ssl_info, record.get("ssl_hostname")),
        "asn": record.get("asn"),
        "org": record.get("asn_org"),
        "isp": record.get("operator"),
        "country": record.get("country"),
        "province": record.get("province"),
        "city": record.get("city"),
        "tags": list(record.get("tags") or []),
        "last_seen": record.get("timestamp") or record.get("explore_timestamp"),
        # ZeroZone 独有信号：不进主 merge，但供 AI 评估阶段使用
        "zz_risk_score": record.get("risk_score"),
        "zz_leak": record.get("leak"),
        "zz_counterfeit": record.get("counterfeit"),
        "zz_accuracy": record.get("accuracy"),
        "zz_company": record.get("company"),
        "zz_beian": record.get("beian"),
        "zz_ssl_subject_org": ssl_info.get("subject_org"),
    }
    return build_normalized_asset("zerozone", derived, record)


def normalize_zerozone_results(data: Dict[str, Any]) -> List[Asset]:
    """把 0.zone 响应（data 列表）归一为 Asset 列表。"""
    records = data.get("data") if isinstance(data, dict) else data
    if not isinstance(records, list):
        return []
    return [normalize_zerozone(rec) for rec in records if isinstance(rec, dict)]
