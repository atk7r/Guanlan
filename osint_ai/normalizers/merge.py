"""去重阶段：按 canonical_key 合并归一后的 Asset。

规则（纯客观合并，不判语义/可达）：
- 集合字段并集去重；
- 标量字段相同去重；不同时被消费值保持单一代表标量（源数最多者优先，平手按 str 稳定
  排序），完整冲突映射另存 metadata["field_conflicts"][字段]，冲突字段名记入 conflicts；
- sources 并集；sources_raw 按源归档（每源列表追加）；
- first_seen 取 min、last_seen 取 max、confidence 取 max。
"""

from __future__ import annotations

from typing import Any, Dict, List

from osint_ai.schemas import Asset


# 集合型派生字段：并集去重
SET_FIELDS = {
    "products", "product_types", "product_catalogs", "product_vendors",
    "favicon_hash", "cname", "dns_a", "cert_sans", "page_types", "image_tags", "tags",
    "real_ips", "resolved_domains",
}
# 分组键 / 单独处理，不当标量（last_seen 由 Asset.last_seen 取 max，不当冲突）
SKIP_FIELDS = {"canonical_key", "host", "sources", "last_seen"}


def _union(target: List[Any], values: Any) -> None:
    items = values if isinstance(values, list) else [values]
    for item in items:
        if item not in target:
            target.append(item)


# 展示形态偏好（确定性选代表，非可靠性权重）：domain 最简洁优先，其次 url、ip
_ASSET_TYPE_ORDER = {"domain": 0, "url": 1, "ip": 2, "service": 3, "unknown": 4}


def _merge_group(key: str, group: List[Asset]) -> Asset:
    # 取消按 confidence 主观权重选代表，改确定性：展示形态偏好 + asset 字母序（可复现）
    primary = min(group, key=lambda a: (_ASSET_TYPE_ORDER.get(a.asset_type, 9), str(a.asset)))
    set_acc: Dict[str, List[Any]] = {field: [] for field in SET_FIELDS}
    scalar_acc: Dict[str, Dict[Any, List[str]]] = {}
    sources: List[str] = []
    sources_raw: Dict[str, List[Any]] = {}
    first_seen = primary.first_seen
    last_seen = primary.last_seen
    confidence = 0.0
    tags: List[Any] = []

    for asset in group:
        source = asset.source
        if source not in sources:
            sources.append(source)
        for src, records in (asset.raw or {}).get("sources_raw", {}).items():
            sources_raw.setdefault(src, []).extend(records if isinstance(records, list) else [records])
        _union(tags, list(asset.tags or []))
        first_seen = min(first_seen, asset.first_seen)
        last_seen = max(last_seen, asset.last_seen)
        confidence = max(confidence, asset.confidence)

        for field, value in (asset.metadata or {}).items():
            if field in SKIP_FIELDS:
                continue
            if field in SET_FIELDS:
                _union(set_acc.setdefault(field, []), value)
            else:
                if value in (None, "", [], {}) or isinstance(value, (list, dict)):
                    continue
                bucket = scalar_acc.setdefault(field, {})
                bucket.setdefault(value, [])
                if source not in bucket[value]:
                    bucket[value].append(source)

    metadata: Dict[str, Any] = {"canonical_key": key, "host": (primary.metadata or {}).get("host")}
    conflicts: List[str] = []
    field_conflicts: Dict[str, Dict[str, List[str]]] = {}
    for field, values in scalar_acc.items():
        if len(values) == 1:
            metadata[field] = next(iter(values))
        else:
            # 多源冲突：被消费字段保持单一代表标量，避免 {值:[源]} dict 泄漏到下游报告/探活匹配；
            # 代表取源数最多者，平手按 str(值) 稳定排序，保证确定性（不做语义/可达判断）。
            metadata[field] = sorted(values, key=lambda val: (-len(values[val]), str(val)))[0]
            field_conflicts[field] = {str(val): srcs for val, srcs in values.items()}
            conflicts.append(field)
    for field, items in set_acc.items():
        if items:
            metadata[field] = items
    metadata["sources"] = sources
    if conflicts:
        metadata["conflicts"] = sorted(conflicts)
        metadata["field_conflicts"] = field_conflicts

    return Asset(
        asset=primary.asset,
        asset_type=primary.asset_type,
        source=primary.source,
        raw={"sources_raw": sources_raw},
        tags=tags,
        confidence=confidence,
        source_confidence=primary.source_confidence,
        first_seen=first_seen,
        last_seen=last_seen,
        metadata=metadata,
    )


def merge_normalized_assets(assets: List[Asset]) -> List[Asset]:
    """按 canonical_key 分组合并，返回去重后的 Asset 列表（按 key 排序，确定性）。"""
    groups: Dict[str, List[Asset]] = {}
    for asset in assets:
        # 跳过无身份（空 asset/空 host）记录：否则各源无 ip/host/url 的畸形记录会全部塌缩进
        # 同一个 "" 桶、合并成一条空白资产流入报告。与 schemas.dedupe_assets 的空值保护一致。
        if not str(asset.asset or "").strip():
            continue
        key = (asset.metadata or {}).get("canonical_key") or asset.normalized_key()
        groups.setdefault(key, []).append(asset)
    return [_merge_group(key, groups[key]) for key in sorted(groups)]
