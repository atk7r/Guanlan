"""VPN/零信任网关反代隧道子域折叠。

被动源常把 WebVPN/零信任网关（深信服 aTrust / SSL VPN 等）的反代隧道子域全量灌进资产
集：形如 `<外部资源改写>.vpn.<root>`（如 `login-cnki-net.vpn.x.edu.cn`），几十上百个，
全部解析到同一网关 IP。它们不是独立资产，只是网关对外部资源的反向代理入口，却把测绘
清单撑爆、淹没真正的本单位资产。

本模块把同一 VPN 网关下的隧道子域折叠成「网关 + N 条隧道」：
- 主信号（确定性）：同 vpn 后缀（`*.vpn.<root>` / `*.<vpnXXX>.<root>` / `*.webvpn.<root>`）
  且大量子域解析到同一网关 IP（众数占比达阈值）。
- 加分信号：server/title/products 命中 Sangfor/aTrust/Sangine/VPN（脱敏数据下常缺失，
  不强依赖，仅在阈值附近辅助确认）。
- 保守保留：IP 偏离网关、不在 vpn 后缀下、或独立成簇不足阈值的子域，一律保留。

纯确定性，不调用 LLM。返回 (kept_assets, vpn_clusters)，任一环异常都原样返回不丢资产。
"""

from __future__ import annotations

import logging
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from osint_ai.normalizers.base import clean_host
from osint_ai.schemas import Asset

logger = logging.getLogger(__name__)

VPN_MIN_TUNNELS = 6        # 一个 vpn 后缀下至少这么多隧道子域才考虑折叠
VPN_GATEWAY_IP_RATIO = 0.6  # 隧道子域解析到同一网关 IP 的众数占比下限

# vpn 网关后缀 label 关键词（命中其一即视为 vpn 后缀边界）
_VPN_LABEL_HINTS = ("vpn", "webvpn", "ztna", "atrust")
# 加分：网关产品/标题/server 关键词（脱敏数据下可能缺失，仅辅助）
_VPN_SIGNAL_TERMS = ("sangfor", "深信服", "atrust", "sangine", "vpn", "零信任", "ssl vpn")


def _is_vpn_label(label: str) -> bool:
    label = str(label or "").strip().lower()
    return any(hint in label for hint in _VPN_LABEL_HINTS)


def _vpn_suffix(host: str, root: str) -> Optional[str]:
    """返回 host 在 root 之下、含 vpn label 的最浅后缀；非 vpn 后缀子域返回 None。

    例：`login-cnki-net.vpn.x.edu.cn`（root=x.edu.cn）-> `vpn.x.edu.cn`。
    host 恰为后缀本身（apex，如 `vpn.x.edu.cn`）不算隧道成员，返回 None。
    """
    host = str(host or "").strip().lower().rstrip(".")
    root = str(root or "").strip().lower().rstrip(".")
    if not host or not root or host == root or not host.endswith("." + root):
        return None
    prefix = host[: -(len(root) + 1)]
    labels = [lb for lb in prefix.split(".") if lb]
    if not labels:
        return None
    # 从最靠近 root 的 label 往左找含 vpn 的，作为后缀边界
    for i in range(len(labels) - 1, -1, -1):
        if _is_vpn_label(labels[i]):
            suffix = ".".join(labels[i:]) + "." + root
            # host 必须严格在后缀之下（即 label 左侧还有内容），否则它就是 apex
            return suffix if host != suffix else None
    return None


def _primary_ip(asset: Asset) -> Optional[str]:
    """取资产的主 IP：优先 real_ips，回退 a_records。"""
    meta = asset.metadata or {}
    for key in ("real_ips", "a_records"):
        values = meta.get(key)
        if isinstance(values, list) and values:
            ip = str(values[0]).strip()
            if ip:
                return ip
    return None


def _has_vpn_signal(assets: List[Asset]) -> bool:
    """该后缀下任一资产是否带 VPN/零信任产品特征（加分信号）。"""
    for asset in assets:
        meta = asset.metadata or {}
        blob = " ".join(
            str(meta.get(field) or "")
            for field in ("server", "title", "protocol")
        ).lower()
        products = " ".join(str(p) for p in (meta.get("products") or [])).lower()
        blob = f"{blob} {products}"
        if any(term in blob for term in _VPN_SIGNAL_TERMS):
            return True
    return False


def _normalize_roots(target: str, roots: Optional[List[str]]) -> List[str]:
    out: List[str] = []
    for value in [target, *(roots or [])]:
        root = str(value or "").strip().lower().rstrip(".")
        if root and root not in out:
            out.append(root)
    return out


def _root_for_host(host: str, roots: List[str]) -> Optional[str]:
    matches = [r for r in roots if host != r and host.endswith("." + r)]
    return max(matches, key=len) if matches else None


def fold_vpn_tunnels(
    assets: List[Asset],
    target: str,
    *,
    roots: Optional[List[str]] = None,
    min_tunnels: int = VPN_MIN_TUNNELS,
    gateway_ratio: float = VPN_GATEWAY_IP_RATIO,
) -> Tuple[List[Asset], List[dict]]:
    """折叠 VPN 网关反代隧道子域，返回 (收敛后 assets, vpn_clusters)。

    只折叠「同 vpn 后缀 + 解析到同一网关 IP」的隧道子域；IP/后缀偏离的一律保留。
    网关 IP 资产打 `VPN网关` 标 + tunnel 计数；折叠成员移出主列表并入 vpn_clusters。
    """
    root_list = _normalize_roots(target, roots)
    if not root_list:
        return assets, []
    try:
        return _fold(assets, root_list, min_tunnels, gateway_ratio)
    except Exception as exc:  # noqa: BLE001 - 折叠失败安静降级，绝不丢资产
        logger.warning("VPN 隧道折叠失败：%s", exc.__class__.__name__)
        return assets, []


def _fold(
    assets: List[Asset], roots: List[str], min_tunnels: int, gateway_ratio: float
) -> Tuple[List[Asset], List[dict]]:
    # 1. 收集 vpn 后缀下的隧道子域（domain/url 型），按后缀分组
    suffix_members: Dict[str, List[Asset]] = {}
    for asset in assets:
        if asset.asset_type not in {"domain", "url"}:
            continue
        host = clean_host(asset.asset)
        if not host:
            continue
        root = _root_for_host(host, roots)
        if root is None:
            continue
        suffix = _vpn_suffix(host, root)
        if suffix is None:
            continue
        suffix_members.setdefault(suffix, []).append(asset)

    if not suffix_members:
        return assets, []

    collapsed_ids: set[int] = set()
    clusters: List[dict] = []
    gateway_ips: Dict[str, str] = {}  # suffix -> 网关 IP

    for suffix, members in suffix_members.items():
        if len(members) < min_tunnels:
            continue
        # 2. 统计成员主 IP，取众数为候选网关 IP
        ip_counts = Counter(ip for ip in (_primary_ip(m) for m in members) if ip)
        resolved_count = sum(ip_counts.values())
        if resolved_count < min_tunnels:
            continue
        gateway_ip, top = ip_counts.most_common(1)[0]
        # 3. 确认网关：众数占比只在「已解析成员」内计算，避免未解析(None)成员稀释占比
        #    （翻页后大量 *.vpn 隧道子域未解析到 IP，若按总数当分母会让占比跌破阈值漏判）
        ratio = top / resolved_count
        if ratio < gateway_ratio and not _has_vpn_signal(members):
            continue
        # 4. 折叠成员 = 解析到网关 IP 的隧道子域 + 同 vpn 后缀下未解析(None)的隧道噪音；
        #    保留解析到「不同 IP」的成员（保守，不误伤真实异 IP 资产）
        fold_members = [m for m in members if _primary_ip(m) in (gateway_ip, None)]
        tunnel_hosts = sorted(clean_host(m.asset) for m in fold_members)
        if len(tunnel_hosts) < min_tunnels:
            continue
        for m in fold_members:
            collapsed_ids.add(id(m))
        gateway_ips[suffix] = gateway_ip
        clusters.append({
            "suffix": suffix,
            "gateway_ip": gateway_ip,
            "tunnel_count": len(tunnel_hosts),
            "members": tunnel_hosts,
            "ip_ratio": round(ratio, 3),
        })

    if not collapsed_ids:
        return assets, []

    kept = [a for a in assets if id(a) not in collapsed_ids]

    # 5. 给网关 IP 资产打标；网关 IP 资产缺失时补一个后缀代表
    gateway_ip_set = set(gateway_ips.values())
    existing_ips = {a.asset for a in kept if a.asset_type == "ip"}
    cluster_by_ip = {c["gateway_ip"]: c for c in clusters}
    for asset in kept:
        if asset.asset_type == "ip" and asset.asset in gateway_ip_set:
            cluster = cluster_by_ip.get(asset.asset)
            if cluster:
                _mark_gateway(asset, cluster)
    for cluster in clusters:
        if cluster["gateway_ip"] not in existing_ips:
            kept.append(_make_gateway_representative(cluster))
            existing_ips.add(cluster["gateway_ip"])

    # 6. 清理网关 IP resolved_domains 里被折叠的隧道残留
    _strip_tunnels_from_resolved(kept, clusters)

    logger.info("VPN 隧道折叠：%d 个隧道子域收敛为 %d 个网关簇", len(collapsed_ids), len(clusters))
    return kept, clusters


def _mark_gateway(asset: Asset, cluster: dict) -> None:
    asset.tags = [*asset.tags, "VPN网关"] if "VPN网关" not in asset.tags else asset.tags
    asset.metadata = dict(asset.metadata or {})
    asset.metadata["vpn_gateway"] = True
    asset.metadata["vpn_tunnel_count"] = cluster["tunnel_count"]
    asset.metadata["vpn_suffix"] = cluster["suffix"]


def _make_gateway_representative(cluster: dict) -> Asset:
    return Asset(
        asset=cluster["suffix"],
        asset_type="domain",
        source="vpn_fold",
        raw={},
        tags=["VPN网关"],
        confidence=0.5,
        metadata={
            "vpn_gateway": True,
            "vpn_gateway_ip": cluster["gateway_ip"],
            "vpn_tunnel_count": cluster["tunnel_count"],
            "vpn_suffix": cluster["suffix"],
            "reachability": "pending",
        },
    )


def _strip_tunnels_from_resolved(assets: List[Asset], clusters: List[dict]) -> None:
    """从存活 IP 的 resolved_domains 里移除被折叠的隧道子域，避免残留。"""
    folded = {
        str(member).strip().lower().rstrip(".")
        for cluster in clusters
        for member in (cluster.get("members") or [])
    }
    if not folded:
        return
    for asset in assets:
        if asset.asset_type != "ip":
            continue
        current = (asset.metadata or {}).get("resolved_domains")
        if not current:
            continue
        remaining = [d for d in current if str(d).strip().lower().rstrip(".") not in folded]
        if remaining == current:
            continue
        asset.metadata = dict(asset.metadata or {})
        if remaining:
            asset.metadata["resolved_domains"] = remaining
        else:
            asset.metadata.pop("resolved_domains", None)
