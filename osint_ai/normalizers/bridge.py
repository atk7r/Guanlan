"""影子接入桥：把现有(旧) Asset 过一遍归一 + 去重，产出 normalized_assets 视图。

不改 collector、不动现有 assets/探活/report。仅在 workflow 写 collect JSON 时额外
落一份 normalized_assets，用于验证 canonical_key 去重与「相同去重、不同保留」在真实
采集数据上的效果。彻底替换时，只需把 derived 的来源从旧 metadata 换成平台原始 record。
"""

from __future__ import annotations

from typing import Any, Dict, List

from osint_ai.normalizers.base import build_normalized_asset
from osint_ai.normalizers.fofa import normalize_fofa_record
from osint_ai.normalizers.hunter import normalize_hunter
from osint_ai.normalizers.merge import merge_normalized_assets
from osint_ai.normalizers.quake import normalize_quake
from osint_ai.normalizers.zerozone import normalize_zerozone
from osint_ai.schemas import Asset


# 平台原始 record -> per-platform normalizer（全字段保存）
_RECORD_NORMALIZERS = {
    "quake": normalize_quake,
    "fofa": normalize_fofa_record,
    "zerozone": normalize_zerozone,
    "hunter": normalize_hunter,
}


def _as_list(value: Any) -> List[Any]:
    if value in (None, "", [], {}):
        return []
    return value if isinstance(value, list) else [value]


def _derived_from_legacy(asset: Asset) -> Dict[str, Any]:
    """从旧 Asset 的 metadata 抽出统一派生字段（缺字段留空，base 负责归一）。"""
    meta = asset.metadata or {}
    value = str(asset.asset or "")
    tls = meta.get("tls") if isinstance(meta.get("tls"), dict) else {}
    return {
        "host": value,
        "ip": meta.get("ip"),
        "port": meta.get("port"),
        "protocol": meta.get("protocol"),
        "url": value if value.startswith(("http://", "https://")) else None,
        "title": meta.get("title"),
        "status_code": meta.get("status_code"),
        "server": meta.get("server"),
        "os": meta.get("os"),
        "products": _as_list(meta.get("component") or meta.get("products")),
        "owner_unit": meta.get("organization") or meta.get("company") or meta.get("owner_unit"),
        "icp": meta.get("beian") or meta.get("icp"),
        "cname": _as_list(meta.get("cname")),
        "is_cdn": meta.get("is_cdn"),
        "cert_sans": _as_list(meta.get("tls_san") or tls.get("san")),
        "favicon_hash": _as_list(meta.get("favicon_hash")),
        "country": meta.get("country"),
        "province": meta.get("province"),
        "city": meta.get("city"),
        "tags": list(asset.tags or []),
        "last_seen": asset.last_seen,
    }


def _platform_records(asset: Asset) -> List[tuple]:
    """挖出 (source, 原始record)：主 raw.source_record + merged_sources 里各源的。"""
    out: List[tuple] = []
    raw = asset.raw or {}
    main = raw.get("source_record")
    if main is not None:
        out.append((asset.source, main))
    for ms in raw.get("merged_sources") or []:
        if isinstance(ms, dict):
            rec = (ms.get("raw") or {}).get("source_record")
            if rec is not None:
                out.append((ms.get("source"), rec))
    return out


def normalize_legacy_assets(assets: List[Asset]) -> List[Asset]:
    """旧 Asset 列表 -> 归一统一 Asset -> 按 canonical_key 去重合并。

    优先用平台原始 record + per-platform normalizer（全字段保存）；无 record 的源
    （dns/real_ip/alive_probe 等）退回从旧 metadata 派生。探活回填不进 normalized
    （normalized 是采集合规视图，可达性由下游判定）。
    """
    normalized: List[Asset] = []
    for asset in assets:
        if not asset.asset:
            continue
        used = False
        for source, record in _platform_records(asset):
            fn = _RECORD_NORMALIZERS.get(source)
            if fn is not None:
                normalized.append(fn(record))
                used = True
        if not used:
            raw_record = {"legacy_metadata": asset.metadata or {}, "asset": str(asset.asset)}
            normalized.append(
                build_normalized_asset(asset.source or "unknown", _derived_from_legacy(asset), raw_record)
            )
    return merge_normalized_assets(normalized)
