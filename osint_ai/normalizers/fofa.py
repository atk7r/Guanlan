"""FOFA results 行 -> 统一 Asset。

FOFA 返回 results 为二维数组，每行字段顺序 == 请求 fields 顺序（无字段名）。
normalizer 先按 fields 对齐成 dict，再抽派生字段。host 字段常为 url 形态。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from osint_ai.normalizers.base import build_normalized_asset
from osint_ai.schemas import Asset


# 与 collectors/fofa.py 的 _FOFA_FIELDS 对齐（主链路走 source_record，本兜底仅用于
# 直接传二维数组 + fields 的旧调用路径）。
FOFA_DEFAULT_FIELDS = [
    "host", "ip", "port", "protocol", "domain",
    "title", "server", "product", "product_category", "version",
    "icp", "as_organization", "as_number",
    "cname", "cname_domain", "certs_subject_cn", "icon_hash",
    "country_name", "region", "city", "os", "lastupdatetime",
]


def _uniq(items: List[Any]) -> List[Any]:
    out: List[Any] = []
    seen: set = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def normalize_fofa_record(record: Dict[str, Any]) -> Asset:
    """把已按 fields 对齐成 dict 的 FOFA 行归一为统一 Asset。"""
    host_raw = record.get("host") or record.get("domain") or record.get("ip")

    derived: Dict[str, Any] = {
        "host": host_raw,
        "ip": record.get("ip"),
        "port": record.get("port"),
        "protocol": record.get("protocol") or record.get("base_protocol"),
        "title": record.get("title"),
        "server": record.get("server"),
        "products": _uniq([record.get("product"), record.get("version")]),
        "product_catalogs": _uniq([record.get("product_category")]),
        "favicon_hash": [record["icon_hash"]] if record.get("icon_hash") else [],
        "cname": _uniq([record.get("cname"), record.get("cname_domain")]),
        "icp": record.get("icp"),
        "owner_unit": record.get("as_organization"),
        "asn": record.get("as_number"),
        "country": record.get("country_name") or record.get("country"),
        "city": record.get("city"),
        "cert_sans": _uniq([record.get("certs_subject_cn")]),
        "last_seen": record.get("lastupdatetime"),
    }
    if host_raw and str(host_raw).startswith(("http://", "https://")):
        derived["url"] = str(host_raw)

    return build_normalized_asset("fofa", derived, record)


def normalize_fofa(row: List[Any], fields: List[str]) -> Asset:
    """把单行 FOFA results（二维数组）按 fields 对齐后归一。"""
    return normalize_fofa_record({field: value for field, value in zip(fields, row)})


def normalize_fofa_results(data: Any, fields: Optional[List[str]] = None) -> List[Asset]:
    """把 FOFA 搜索响应（含 results 二维数组）归一为 Asset 列表。"""
    results = data.get("results") if isinstance(data, dict) else data
    if not isinstance(results, list):
        return []
    fields = fields or FOFA_DEFAULT_FIELDS
    return [normalize_fofa(row, fields) for row in results if isinstance(row, list)]
