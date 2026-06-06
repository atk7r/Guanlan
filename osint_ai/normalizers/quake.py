"""Quake service 记录 -> 统一 Asset。

按 docs/API.md 的 Quake 派生映射抽取派生字段，原始记录整体存 sources_raw。
产品识别取 components（service.http.server 常空）；CDN/托管线索取 dns.cname/is_wildcard
+ location.scene_cn + hostname；归属取 icp.main_licence.unit。
"""

from __future__ import annotations

from typing import Any, Dict, List

from osint_ai.normalizers.base import build_normalized_asset, clean_host, normalize_port
from osint_ai.schemas import Asset


def _uniq(items: List[Any]) -> List[Any]:
    out: List[Any] = []
    seen: set = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _flatten(items: Any, key: str) -> List[Any]:
    out: List[Any] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        value = item.get(key)
        if isinstance(value, list):
            out.extend(value)
        elif value:
            out.append(value)
    return _uniq(out)


def _scheme(service_name: Any, port: Any) -> str:
    name = str(service_name or "").lower()
    if "ssl" in name or "https" in name or normalize_port(port) == 443:
        return "https"
    return "http"


def _cert_sans(service: Dict[str, Any]) -> List[str]:
    tls = service.get("tls") or {}
    try:
        ext = tls["handshake_log"]["server_certificates"]["certificate"]["parsed"]["extensions"]
        names = ext.get("subject_alt_name", {}).get("dns_names")
        return list(names) if isinstance(names, list) else []
    except (KeyError, TypeError):
        return []


def normalize_quake(record: Dict[str, Any]) -> Asset:
    """把单条 Quake service 记录归一为统一 Asset。"""
    service = record.get("service") or {}
    http = service.get("http") or {}
    location = record.get("location") or {}
    components = record.get("components") or []
    dns = service.get("dns") or {}
    icp = http.get("icp") or {}
    favicon = http.get("favicon") or {}

    host = http.get("host") or record.get("domain") or record.get("hostname")
    port = record.get("port") or service.get("port")

    derived: Dict[str, Any] = {
        "host": host,
        "ip": record.get("ip"),
        "port": port,
        "protocol": service.get("name"),
        "transport": record.get("transport"),
        "title": http.get("title"),
        "status_code": http.get("status_code"),
        "server": http.get("server"),
        "products": [
            c.get("product_name_cn") or c.get("product_name_en")
            for c in components
            if isinstance(c, dict)
        ],
        "product_types": _flatten(components, "product_type"),
        "product_catalogs": _flatten(components, "product_catalog"),
        "product_vendors": _uniq(
            [c.get("product_vendor") for c in components if isinstance(c, dict) and c.get("product_vendor")]
        ),
        "favicon_hash": [favicon.get("hash")] if favicon.get("hash") else [],
        "owner_unit": (icp.get("main_licence") or {}).get("unit"),
        "icp": icp.get("licence"),
        "cname": dns.get("cname") or [],
        "dns_a": dns.get("a") or [],
        "dns_is_wildcard": dns.get("is_wildcard"),
        "scene": location.get("scene_cn"),
        "rdns": record.get("hostname"),
        "cert_sans": _cert_sans(service),
        "org": record.get("org"),
        "asn": record.get("asn"),
        "isp": location.get("isp"),
        "asname": location.get("asname"),
        "country": location.get("country_cn"),
        "province": location.get("province_cn"),
        "city": location.get("city_cn"),
        "page_types": http.get("page_type") or [],
        "image_tags": _flatten(record.get("images"), "tags"),
        "last_seen": record.get("time"),
    }
    if host:
        derived["url"] = f"{_scheme(service.get('name'), port)}://{clean_host(host)}"

    return build_normalized_asset("quake", derived, record)


def normalize_quake_results(data: Dict[str, Any]) -> List[Asset]:
    """把 Quake 服务数据接口返回（含 data 列表）归一为 Asset 列表。"""
    records = data.get("data") if isinstance(data, dict) else data
    if not isinstance(records, list):
        return []
    return [normalize_quake(rec) for rec in records if isinstance(rec, dict)]
