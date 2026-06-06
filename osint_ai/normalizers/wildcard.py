"""泛解析(通配 DNS)塌缩。

被动源(fofa/quake 等)常把通配子域(`*.pass.example.edu`)灌进资产集:任意随机前缀
子域都解析到同一兜底 IP、返回同一兜底响应(多为 404/空标题)。它们不是真实资产,却会
把测绘清单撑爆,还会掩盖真实服务(真实子域也走通配,探活同样拿 404)。

本模块把通配噪音子域**收敛成一个代表 + 簇明细**(不删真实服务):
- 检测:对"挂了很多子域的中间后缀"做判定 —— 有 resolve_fn 时主动探随机标签(权威),
  否则按"同后缀下噪音占比"被动判定。
- 成员分类(确定性,保真实):只塌"无任何有意义标题且状态非 200/302/401"的噪音成员;
  只要有真实信号(有意义标题 / 存活状态 / 异 IP)就保留。
- 产物:被塌成员移出主 assets,生成一个后缀 apex 代表资产 + 顶层 wildcard_clusters 明细。

纯确定性,不调用 LLM。
"""

from __future__ import annotations

import logging
import re
import uuid
from collections import Counter
from typing import Any, Callable, Dict, List, Optional, Tuple

from osint_ai.normalizers.base import clean_host
from osint_ai.schemas import Asset
from osint_ai.text_utils import is_meaningful_title

logger = logging.getLogger(__name__)

# 默认阈值(模块常量，便于后续提升为配置)。
WILDCARD_MIN_MEMBERS = 8        # 一个后缀至少这么多子域才考虑判通配
WILDCARD_SAME_FP_RATIO = 0.8    # 被动判定:噪音成员占比达到此值才算通配
WILDCARD_PROBE_LABELS = 2       # 主动探测发送的随机标签数

_LIVE_STATUS = {200, 302, 401}  # 存活状态:有真实响应，不算噪音
_HEX_LABEL_RE = re.compile(r"^[0-9a-f]{8,}$", re.IGNORECASE)

# 类型别名:resolve_fn(hosts) -> {host: {"a": [...], "cname": [...]}} 或 None
ResolveFn = Callable[[List[str]], Optional[Dict[str, dict]]]


def _status_ints(values: Any) -> List[int]:
    """把 status_code(标量或 field_conflicts 的 {值:[源]})解析成 int 列表。"""
    out: List[int] = []
    items = list(values.keys()) if isinstance(values, dict) else [values]
    for item in items:
        try:
            out.append(int(item))
        except (TypeError, ValueError):
            continue
    return out


def _host_titles(assets: List[Asset]) -> List[str]:
    """收集该 host 所有资产形态(含 field_conflicts)的候选标题。"""
    titles: List[str] = []
    for asset in assets:
        meta = asset.metadata or {}
        if meta.get("title") not in (None, ""):
            titles.append(str(meta.get("title")))
        conflicts = meta.get("field_conflicts") or {}
        if isinstance(conflicts.get("title"), dict):
            titles.extend(str(t) for t in conflicts["title"].keys())
    return titles


def _host_statuses(assets: List[Asset]) -> List[int]:
    """收集该 host 所有资产形态(含 field_conflicts)的候选状态码。"""
    out: List[int] = []
    for asset in assets:
        meta = asset.metadata or {}
        out.extend(_status_ints(meta.get("status_code")))
        conflicts = meta.get("field_conflicts") or {}
        if "status_code" in conflicts:
            out.extend(_status_ints(conflicts["status_code"]))
    return out


def _is_noise(assets: List[Asset]) -> bool:
    """该 host 是否为通配噪音:无任一有意义标题，且无任一存活状态(200/302/401)。

    保守口径——只要有真实信号(有意义标题或存活状态)就判非噪音，保住真实服务。
    """
    if any(is_meaningful_title(t) for t in _host_titles(assets)):
        return False
    if any(code in _LIVE_STATUS for code in _host_statuses(assets)):
        return False
    return True


def _is_synthetic_host(host: str, zone: str) -> bool:
    """探活前保守识别明显合成的通配子域名。"""
    host = str(host or "").strip().lower().rstrip(".")
    zone = str(zone or "").strip().lower().rstrip(".")
    if not host or not zone or host == zone or not host.endswith("." + zone):
        return False
    prefix = host[: -(len(zone) + 1)]
    labels = [label for label in prefix.split(".") if label]
    if not labels:
        return False
    if any(_HEX_LABEL_RE.match(label) for label in labels):
        return True
    if labels[0] in {"_", "acme-challenge", "me-challenge"}:
        return True
    if len(labels) >= 3:
        return True
    if any("localhost" in label for label in labels):
        return True
    return False


def _normalize_roots(target: str, roots: Optional[List[str]] = None) -> List[str]:
    values = [target, *(roots or [])]
    normalized: List[str] = []
    for value in values:
        root = str(value or "").strip().lower().rstrip(".")
        if root and root not in normalized:
            normalized.append(root)
    return normalized


def _root_for_host(host: str, roots: List[str]) -> Optional[str]:
    matches = [root for root in roots if host != root and host.endswith("." + root)]
    return max(matches, key=len) if matches else None


def _parent_suffixes(host: str, target: str) -> List[str]:
    """host 在 target 之下的严格中间后缀(不含 host 自身、不含 target 及以上)。"""
    if host == target or not host.endswith("." + target):
        return []
    labels = host.split(".")
    depth = len(target.split("."))
    return [".".join(labels[i:]) for i in range(1, len(labels) - depth)]


def _members_of(suffix: str, hosts: List[str]) -> List[str]:
    return [h for h in hosts if h == suffix or h.endswith("." + suffix)]


def _rand_label() -> str:
    return uuid.uuid4().hex[:12]


def _active_wildcard(suffix: str, resolve_fn: ResolveFn) -> Optional[bool]:
    """主动探测:随机标签能解析则后缀为通配。resolve_fn 异常/无结果时返回 None(交被动判定)。"""
    probes = [f"{_rand_label()}.{_rand_label()}.{suffix}" for _ in range(WILDCARD_PROBE_LABELS)]
    try:
        resolved = resolve_fn(probes)
    except Exception as exc:  # noqa: BLE001 - 探测失败安静降级
        logger.warning("通配主动探测失败(%s):%s", suffix, exc.__class__.__name__)
        return None
    if resolved is None:
        return None
    return any((resolved.get(h) or {}).get("a") for h in probes)


def _confirm_wildcard(suffix: str, members: List[str], host_assets: Dict[str, List[Asset]],
                      resolve_fn: Optional[ResolveFn], same_fp_ratio: float) -> bool:
    """判定后缀是否通配:有 resolve_fn 优先主动(权威)，否则/探测无果时退被动占比。"""
    if resolve_fn is not None:
        active = _active_wildcard(suffix, resolve_fn)
        if active is not None:
            return active
    noise = sum(1 for h in members if _is_noise(host_assets[h]))
    return bool(members) and noise / len(members) >= same_fp_ratio


def _matches_catchall_status(assets: List[Asset], catchall: Any) -> bool:
    statuses = _host_statuses(assets)
    if catchall is None:
        return not statuses
    return catchall in statuses


def prune_wildcard_noise(
    assets: List[Asset],
    target: str,
    *,
    roots: Optional[List[str]] = None,
    min_members: int = WILDCARD_MIN_MEMBERS,
    resolve_fn: Optional[ResolveFn] = None,
) -> Tuple[List[Asset], List[dict]]:
    """探活前剪枝:仅在主动确认的通配后缀下剪掉明显合成且无有意义标题的子域。

    返回 (保留的 assets, pruned_clusters)。resolve_fn 不可用时不做任何剪枝。
    """
    root_list = _normalize_roots(target, roots)
    if not root_list or resolve_fn is None:
        return assets, []

    try:
        host_assets: Dict[str, List[Asset]] = {}
        host_roots: Dict[str, str] = {}
        for asset in assets:
            if asset.asset_type not in {"domain", "url"}:
                continue
            host = clean_host(asset.asset)
            if not host:
                continue
            root = _root_for_host(host, root_list)
            if root is None:
                continue
            host_assets.setdefault(host, []).append(asset)
            host_roots[host] = root
        hosts = list(host_assets)
        if not hosts:
            return assets, []

        child_count: Counter = Counter()
        root_count: Counter = Counter()
        for host in hosts:
            root = host_roots[host]
            root_count[root] += 1
            for suffix in _parent_suffixes(host, root):
                child_count[suffix] += 1
        candidates = {
            suf for suf, count in child_count.items() if count >= min_members
        } | {
            root for root, count in root_count.items() if count >= min_members
        }
        if not candidates:
            return assets, []

        confirmed: set[str] = set()
        for suffix in candidates:
            active = _active_wildcard(suffix, resolve_fn)
            if active is True:
                confirmed.add(suffix)
        if not confirmed:
            return assets, []

        minimal = sorted(s for s in confirmed if not any(o != s and s.endswith("." + o) for o in confirmed))
        pruned_ids: set[int] = set()
        clusters: List[dict] = []
        for suffix in minimal:
            members = _members_of(suffix, hosts)
            synthetic_hosts = sorted(
                h for h in members
                if h != suffix
                and _is_synthetic_host(h, suffix)
                and not any(is_meaningful_title(t) for t in _host_titles(host_assets[h]))
            )
            if not synthetic_hosts:
                continue
            for host in synthetic_hosts:
                for asset in host_assets[host]:
                    pruned_ids.add(id(asset))
            clusters.append({
                "zone": suffix,
                "count": len(synthetic_hosts),
                "members": synthetic_hosts,
                "phase": "pre_probe",
            })
        if not pruned_ids:
            return assets, []
        kept = [asset for asset in assets if id(asset) not in pruned_ids]
        logger.info("探活前泛解析剪枝:%d 个合成子域剪除为 %d 个簇", len(pruned_ids), len(clusters))
        return kept, clusters
    except Exception as exc:  # noqa: BLE001
        logger.warning("探活前泛解析剪枝失败:%s", exc.__class__.__name__)
        return assets, []


def merge_wildcard_clusters(*groups: List[dict]) -> List[dict]:
    """按 zone 合并多阶段 wildcard cluster 明细，count 相加、members 去重。"""
    merged: dict[str, dict] = {}
    for clusters in groups:
        for cluster in clusters or []:
            zone = str(cluster.get("zone") or "").strip().lower().rstrip(".")
            if not zone:
                continue
            item = merged.setdefault(
                zone,
                {
                    "zone": zone,
                    "catchall_status": cluster.get("catchall_status"),
                    "count": 0,
                    "members": [],
                    "phases": [],
                },
            )
            if item.get("catchall_status") in (None, "") and cluster.get("catchall_status") not in (None, ""):
                item["catchall_status"] = cluster.get("catchall_status")
            item["count"] = int(item.get("count") or 0) + int(cluster.get("count") or len(cluster.get("members") or []))
            for member in cluster.get("members") or []:
                member_text = str(member)
                if member_text not in item["members"]:
                    item["members"].append(member_text)
            phase = cluster.get("phase")
            if phase and phase not in item["phases"]:
                item["phases"].append(phase)
            for phase in cluster.get("phases") or []:
                if phase and phase not in item["phases"]:
                    item["phases"].append(phase)
    return [
        {
            "zone": item["zone"],
            "catchall_status": item.get("catchall_status"),
            "count": item.get("count", 0),
            "members": sorted(item.get("members") or []),
            "phases": item.get("phases") or [],
        }
        for item in sorted(merged.values(), key=lambda value: value["zone"])
    ]


def collapse_wildcards(
    assets: List[Asset],
    target: str,
    *,
    roots: Optional[List[str]] = None,
    min_members: int = WILDCARD_MIN_MEMBERS,
    same_fp_ratio: float = WILDCARD_SAME_FP_RATIO,
    resolve_fn: Optional[ResolveFn] = None,
    pre_pruned: Optional[List[dict]] = None,
) -> Tuple[List[Asset], List[dict]]:
    """把 target 下的通配噪音子域塌缩成代表 + 簇明细。

    返回 (收敛后的 assets, wildcard_clusters)。任一环异常/不满足阈值时原样返回，绝不丢真实资产。
    """
    root_list = _normalize_roots(target, roots)
    if not root_list:
        return _pre_only_result(assets, pre_pruned)

    # 1. 收集 target 严格子域的 domain/url 资产，按 host 归并
    host_assets: Dict[str, List[Asset]] = {}
    host_roots: Dict[str, str] = {}
    for asset in assets:
        if asset.asset_type not in {"domain", "url"}:
            continue
        host = clean_host(asset.asset)
        if not host:
            continue
        root = _root_for_host(host, root_list)
        if root is None:
            continue
        host_assets.setdefault(host, []).append(asset)
        host_roots[host] = root
    hosts = list(host_assets)
    if not hosts:
        return _pre_only_result(assets, pre_pruned)

    # 2. 候选后缀:子域数 >= min_members 的中间后缀
    child_count: Counter = Counter()
    root_count: Counter = Counter()
    for host in hosts:
        root = host_roots[host]
        root_count[root] += 1
        for suffix in _parent_suffixes(host, root):
            child_count[suffix] += 1
    root_candidates = {root for root, count in root_count.items() if count >= min_members}
    candidates = {suf for suf, count in child_count.items() if count >= min_members} | root_candidates
    if not candidates:
        return _pre_only_result(assets, pre_pruned)

    # 3. 逐候选确认通配
    confirmed: set[str] = set()
    for suffix in candidates:
        if suffix in root_candidates:
            if resolve_fn is not None and _active_wildcard(suffix, resolve_fn) is True:
                confirmed.add(suffix)
            continue
        if _confirm_wildcard(suffix, _members_of(suffix, hosts), host_assets, resolve_fn, same_fp_ratio):
            confirmed.add(suffix)
    if not confirmed:
        return _pre_only_result(assets, pre_pruned)

    # 4. 只保留最浅后缀(深层通配后缀被浅层吸收，避免重复塌缩)
    minimal = sorted(s for s in confirmed if not any(o != s and s.endswith("." + o) for o in confirmed))

    # 5. 分类塌缩
    collapsed_ids: set[int] = set()
    clusters: List[dict] = []
    representatives: List[Asset] = []
    for suffix in minimal:
        members = _members_of(suffix, hosts)
        noise_candidates = sorted(h for h in members if _is_noise(host_assets[h]))
        status_counter = Counter(s for h in noise_candidates for s in _host_statuses(host_assets[h]))
        catchall = status_counter.most_common(1)[0][0] if status_counter else None
        noise_hosts = sorted(
            h for h in noise_candidates
            if _matches_catchall_status(host_assets[h], catchall)
        )
        if len(noise_hosts) < min_members:
            continue
        for host in noise_hosts:
            for asset in host_assets[host]:
                collapsed_ids.add(id(asset))
        clusters.append({
            "zone": suffix,
            "catchall_status": catchall,
            "count": len(noise_hosts),
            "members": noise_hosts,
            "phase": "post_probe",
        })

    merged_clusters = merge_wildcard_clusters(pre_pruned or [], clusters)
    kept = [a for a in assets if id(a) not in collapsed_ids]
    for cluster in merged_clusters:
        zone = cluster["zone"]
        for asset in kept:
            if clean_host(asset.asset) == zone and "泛解析" not in asset.tags:
                asset.tags = [*asset.tags, "泛解析"]

    # 为每个簇 zone 补代表:跳过已建代表、以及保留下来的同名真实 apex（避免同 host 重复）。
    # 覆盖所有路径——含「只在探活前剪、探活后无塌缩」的 zone（否则它只有簇明细、缺代表）。
    existing_hosts = {clean_host(a.asset) for a in kept} | {a.asset for a in representatives}
    for cluster in merged_clusters:
        zone = cluster["zone"]
        if zone not in existing_hosts:
            representatives.append(_make_representative(zone, cluster["count"], cluster.get("catchall_status")))
            existing_hosts.add(zone)

    _strip_collapsed_domains_from_resolved(kept, merged_clusters)

    if collapsed_ids:
        logger.info("泛解析塌缩:%d 个噪音子域收敛为 %d 个簇", len(collapsed_ids), len(clusters))
    return kept + representatives, merged_clusters


def _strip_collapsed_domains_from_resolved(assets: List[Asset], clusters: List[dict]) -> None:
    """Remove collapsed wildcard members from surviving IP resolved_domains."""
    collapsed_domains = {
        str(member).strip().lower().rstrip(".")
        for cluster in clusters
        for member in (cluster.get("members") or [])
        if member
    }
    if not collapsed_domains:
        return
    for asset in assets:
        if asset.asset_type != "ip":
            continue
        current = (asset.metadata or {}).get("resolved_domains")
        if not current:
            continue
        remaining = [
            domain
            for domain in current
            if str(domain).strip().lower().rstrip(".") not in collapsed_domains
        ]
        if remaining == current:
            continue
        asset.metadata = dict(asset.metadata or {})
        if remaining:
            asset.metadata["resolved_domains"] = remaining
        else:
            asset.metadata.pop("resolved_domains", None)


def _pre_only_result(assets: List[Asset], pre_pruned: Optional[List[dict]]) -> Tuple[List[Asset], List[dict]]:
    """collapse 未塌缩任何 zone 时的结果:仅按 pre_pruned 出簇明细 + 补缺失代表(去重同名 apex)。"""
    clusters = merge_wildcard_clusters(pre_pruned or [])
    existing = {clean_host(a.asset) for a in assets}
    reps: List[Asset] = []
    for cluster in clusters:
        if cluster["zone"] not in existing:
            reps.append(_make_representative(cluster["zone"], cluster["count"], cluster.get("catchall_status")))
            existing.add(cluster["zone"])
    return assets + reps, clusters


def _make_representative(zone: str, count: int, catchall: Any) -> Asset:
    return Asset(
        asset=zone,
        asset_type="domain",
        source="wildcard",
        raw={},
        tags=["泛解析", "噪音资产"],
        confidence=0.1,
        metadata={
            "wildcard_zone": zone,
            "wildcard_members_count": count,
            "catchall_status": catchall,
            "reachability": "low",
        },
    )
