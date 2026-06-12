"""影子接入桥：把现有(旧) Asset 过一遍归一 + 去重，产出 normalized_assets 视图。

不改 collector、不动现有 assets/探活/report。仅在 workflow 写 collect JSON 时额外
落一份 normalized_assets，用于验证 canonical_key 去重与「相同去重、不同保留」在真实
采集数据上的效果。彻底替换时，只需把 derived 的来源从旧 metadata 换成平台原始 record。
"""

from __future__ import annotations

from typing import Any, Dict, List

from osint_ai.normalizers.base import build_normalized_asset, canonical_key, clean_host, normalize_port
from osint_ai.normalizers.fofa import normalize_fofa_record
from osint_ai.normalizers.hunter import normalize_hunter
from osint_ai.normalizers.merge import merge_normalized_assets
from osint_ai.normalizers.quake import normalize_quake
from osint_ai.normalizers.zerozone import normalize_zerozone
from osint_ai.schemas import Asset
from osint_ai.text_utils import is_meaningful_title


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
        "real_ips": _as_list(meta.get("real_ips")),
        "resolved_domains": _as_list(meta.get("resolved_domains")),
        "probable_cdn": meta.get("probable_cdn"),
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
    sources_raw = raw.get("sources_raw")
    if isinstance(sources_raw, dict):
        for source, records in sources_raw.items():
            for record in _as_list(records):
                if isinstance(record, dict) and "legacy_metadata" in record:
                    continue
                out.append((str(source), record))
    main = raw.get("source_record")
    if main is not None:
        out.append((asset.source, main))
    for ms in raw.get("merged_sources") or []:
        if isinstance(ms, dict):
            rec = (ms.get("raw") or {}).get("source_record")
            if rec is not None:
                out.append((ms.get("source"), rec))
    return out


def _legacy_sources(asset: Asset) -> set:
    srcs = {asset.source}
    for source in (asset.metadata or {}).get("sources") or []:
        if source:
            srcs.add(str(source))
    for item in (asset.raw or {}).get("merged_sources") or []:
        if isinstance(item, dict) and item.get("source"):
            srcs.add(str(item["source"]))
    return srcs


def _reachability(status: Any, title: Any, tags: List[str], has_alive_probe: bool, tls_error: Any) -> str:
    """与 report._asset_layer 同源的可达性三层（确定性）。"""
    try:
        code = int(status) if status not in (None, "") else None
    except (TypeError, ValueError):
        code = None
    tagstr = " ".join(tags or [])
    if has_alive_probe and code in (200, 302, 401) and is_meaningful_title(title):
        return "confirmed"
    if code == 404 or (code == 403 and "WAF" not in tagstr) or tls_error == "san_mismatch" or "噪音资产" in (tags or []):
        return "low"
    return "pending"


def _reachability_index(legacy: List[Asset]) -> Dict[str, Dict[str, Any]]:
    """从旧 assets(含探活回填)建 canonical_key -> 探活信息(优先 alive_probe 命中条目)。"""
    idx: Dict[str, Dict[str, Any]] = {}
    for asset in legacy:
        meta = asset.metadata or {}
        host = clean_host(asset.asset) or str(meta.get("ip") or "")
        key = canonical_key(host, normalize_port(meta.get("port")))
        has_ap = "alive_probe" in _legacy_sources(asset)
        info = {
            "status_code": meta.get("status_code"),
            "title": meta.get("title"),
            "tags": list(asset.tags or []),
            "has_alive_probe": has_ap,
            "tls_error": asset.tls_error or meta.get("tls_error"),
        }
        cur = idx.get(key)
        if cur is None or (has_ap and not cur["has_alive_probe"]):
            idx[key] = info
    return idx


# verification 过程元数据：_mark_attempted 探活后写到原始 assets 上，但平台 record 重建
# （normalize_legacy_assets）只搬 tags 不搬 metadata，会被整条丢弃。需随 reachability 一起
# 按 canonical_key 回填，供 report 原因分析 / MCP 摘要计数 / learning 探活计数消费。
_VERIFY_PROCESS_FIELDS = (
    "alive_probe_attempted",
    "alive_probe_reachable",
    "alive_probe_targets",
    "dns_lookup_attempted",
    "real_ip_attempted",
    "unreachable_reason",
    "unreachable_detail",
    "cdn_bypass",
)


def _verify_process_index(legacy: List[Asset]) -> Dict[str, Dict[str, Any]]:
    """从旧 assets 收集 _mark_attempted 写入的探活过程元数据，按 canonical_key 归档。

    只采被标过（alive_probe_attempted）的资产；同 key 首条命中即固定（legacy 中 probe_assets
    顺序在前，确定性）。reachable=False、unreachable_reason 等有效值如实保留。
    """
    idx: Dict[str, Dict[str, Any]] = {}
    for asset in legacy:
        meta = asset.metadata or {}
        if not meta.get("alive_probe_attempted"):
            continue
        host = clean_host(asset.asset) or str(meta.get("ip") or "")
        key = meta.get("canonical_key") or canonical_key(host, normalize_port(meta.get("port")))
        if key in idx:
            continue
        idx[key] = {field: meta[field] for field in _VERIFY_PROCESS_FIELDS if field in meta}
    return idx


def _backfill_reachability(merged: List[Asset], legacy: List[Asset]) -> None:
    """把探活结果按 canonical_key 回填进 normalized：status/title + reachability + alive_probe
    来源 + 探活过程元数据（attempted/reachable/targets/unreachable_reason）。"""
    idx = _reachability_index(legacy)
    proc_idx = _verify_process_index(legacy)
    for asset in merged:
        meta = asset.metadata
        proc = proc_idx.get(meta.get("canonical_key"))
        if proc:
            # 平台 record 重建丢失的探活过程元数据，按 key 还原（在 reachability 之前，
            # 即便该 key 无 reachability 信息也保证过程字段回填）
            meta.update(proc)
        info = idx.get(meta.get("canonical_key"))
        if info is None:
            meta["reachability"] = "pending"
            continue
        if info["has_alive_probe"]:
            # 仅探活结果才回填/覆盖 status/title（非探活的 legacy 值不覆盖平台 record）
            if info["status_code"] not in (None, ""):
                meta["status_code"] = info["status_code"]
            if info["title"]:
                meta["title"] = info["title"]
            if "alive_probe" not in (meta.get("sources") or []):
                meta["sources"] = (meta.get("sources") or []) + ["alive_probe"]
        meta["reachability"] = _reachability(
            info["status_code"], info["title"], info["tags"], info["has_alive_probe"], info["tls_error"]
        )


def _augment_tags(asset: Asset, extra: List[Any]) -> None:
    """把 extra 标签并入资产 tags（去重，保序）。

    平台 record 只能还原平台自带标签；WAF / cdn / 证书 / 噪音资产 / 待验证等是
    verification 阶段后加的主机级标签，不在 record 里。重建分支若不并回这些标签，
    归一就不幂等（再归一一次会丢 WAF，把 WAF 403 误降级为 low）。
    """
    if not extra:
        return
    tags = list(asset.tags or [])
    for tag in extra:
        if tag not in tags:
            tags.append(tag)
    asset.tags = tags


def normalize_legacy_assets(assets: List[Asset]) -> List[Asset]:
    """旧 Asset 列表 -> 归一统一 Asset -> 按 canonical_key 去重合并 -> 回填可达性。

    优先用平台原始 record + per-platform normalizer（全字段保存）；无 record 的源
    （dns/real_ip/alive_probe）退回从旧 metadata 派生。合并后把探活结果按 canonical_key
    回填，给每条加确定性 `reachability`（confirmed/pending/low），供 report 直接消费。

    重建分支会把原资产上的 verification 标签（WAF/cdn 等，不在平台 record 里）并回
    重建资产，保证 `normalize_legacy_assets` 对 tags 幂等。
    """
    normalized: List[Asset] = []
    for asset in assets:
        if not asset.asset:
            continue
        extra_tags = list(asset.tags or [])
        used = False
        for source, record in _platform_records(asset):
            fn = _RECORD_NORMALIZERS.get(source)
            if fn is not None:
                rebuilt = fn(record)
                _augment_tags(rebuilt, extra_tags)
                normalized.append(rebuilt)
                used = True
        if not used:
            raw_record = {"legacy_metadata": asset.metadata or {}, "asset": str(asset.asset)}
            normalized.append(
                build_normalized_asset(asset.source or "unknown", _derived_from_legacy(asset), raw_record)
            )
    merged = merge_normalized_assets(normalized)
    _backfill_reachability(merged, assets)
    return merged


def assets_for_report(payload: Dict[str, Any]) -> List[Asset]:
    """report 消费入口：新 collect JSON（有 normalized_assets 标志）从 assets 实时重算
    normalized（去重 + 全字段 + 最新 reachability），旧 collect JSON 回退原始 assets。

    不直接读 collect JSON 里的 normalized_assets 快照——它是采集时固化的，normalizer
    逻辑演进后会过时；从 assets（带 source_record）实时重算保证与最新逻辑一致。
    """
    raw = [Asset.from_dict(item) for item in payload.get("assets", []) if isinstance(item, dict)]
    if raw and payload.get("normalized_assets") is not None:
        return normalize_legacy_assets(raw)
    return raw
