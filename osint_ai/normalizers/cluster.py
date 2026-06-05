"""同源关联聚类（ARL 式资产架构）。

把去重后的 normalized 资产按多键（cname 的 eTLD+1 / favicon hash / C段）并查集聚类，
输出"同源簇"。簇性质用确定性结构判定：cname eTLD+1 ≠ 目标根域 → 第三方托管(provider=该域)，
否则自建；产品/协议作为事实证据保留，供后续 AI/memory 做语义细分（VPN/邮件/WAF）。
纯函数，不调用 LLM，不引入关键词库（托管方/WAF 细分由 provider 域名 + 后续 memory 承担）。
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional

from osint_ai.schemas import Asset


# 内置极简两级公共后缀（够判中国教育/企业目标的 eTLD+1，零依赖）
_TWO_LEVEL_SUFFIXES = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "com.hk", "org.hk", "edu.hk", "com.tw", "edu.tw", "co.uk", "org.uk",
}


def etld1(host: Any) -> str:
    """提取 eTLD+1（注册域）。内置后缀表，覆盖常见多级后缀。"""
    parts = [p for p in str(host or "").lower().strip(".").split(".") if p]
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return ".".join(parts)


def _vals(value: Any) -> List[Any]:
    """统一取值：标量冲突时 metadata 字段是 {值:[源]} dict。"""
    if isinstance(value, dict):
        return list(value.keys())
    if isinstance(value, list):
        return value
    return [value] if value not in (None, "", [], {}) else []


def _c_seg(ip: Any) -> Optional[str]:
    """IPv4 -> /24 C段；非 IPv4 返回 None。"""
    text = str(ip or "")
    octets = text.split(".")
    if len(octets) == 4 and all(o.isdigit() and 0 <= int(o) <= 255 for o in octets):
        return ".".join(octets[:3]) + ".0/24"
    return None


class _DSU:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def _keys_for(asset: Asset, root: str) -> set:
    """资产参与聚类的键：外部 cname 的 eTLD+1 / favicon hash / C段。"""
    meta = asset.metadata or {}
    keys: set = set()
    for cname in meta.get("cname", []) or []:
        e = etld1(cname)
        if e and e != root:
            keys.add(("cname", e))
    for fh in meta.get("favicon_hash", []) or []:
        if fh:
            keys.add(("favicon", str(fh)))
    for ip in _vals(meta.get("ip")):
        seg = _c_seg(ip)
        if seg:
            keys.add(("cseg", seg))
    return keys


def _build_cluster(members: List[Asset], root: str) -> Dict[str, Any]:
    """汇总一个簇的归属/证据/产品事实。"""
    external_cnames: List[str] = []
    favicons: set = set()
    csegs: set = set()
    products: set = set()
    protocols: set = set()
    keys: List[str] = []
    for a in members:
        m = a.metadata or {}
        keys.append(m.get("canonical_key") or str(a.asset))
        for cname in m.get("cname", []) or []:
            e = etld1(cname)
            if e and e != root:
                external_cnames.append(e)
        favicons.update(str(f) for f in (m.get("favicon_hash") or []) if f)
        for ip in _vals(m.get("ip")):
            seg = _c_seg(ip)
            if seg:
                csegs.add(seg)
        products.update(str(p) for p in (m.get("products") or []) if p)
        protocols.update(str(p) for p in _vals(m.get("protocol")) if p)

    if external_cnames:
        # provider = 最常见的外部注册域
        counts: Dict[str, int] = defaultdict(int)
        for e in external_cnames:
            counts[e] += 1
        provider = max(counts, key=counts.get)
        cluster_type = "third_party_hosted"
    else:
        provider = None
        cluster_type = "self_hosted"

    evidence: Dict[str, List[str]] = {}
    if external_cnames:
        evidence["cname"] = sorted(set(external_cnames))
    if favicons:
        evidence["favicon"] = sorted(favicons)
    if csegs:
        evidence["cseg"] = sorted(csegs)

    return {
        "members": keys,
        "size": len(keys),
        "cluster_type": cluster_type,
        "provider": provider,
        "evidence": evidence,
        "products": sorted(products),
        "protocols": sorted(protocols),
    }


def cluster_assets(assets: List[Asset], target: str) -> List[Dict[str, Any]]:
    """把 normalized 资产聚成同源簇，返回按 size 降序的簇列表（确定性）。

    target 用于算根域（cname 指向根域内不算第三方）。无外部关联键的资产自成单点簇。
    """
    root = etld1(target)
    n = len(assets)
    if n == 0:
        return []

    dsu = _DSU(n)
    keymap: Dict[Any, List[int]] = defaultdict(list)
    for i, asset in enumerate(assets):
        for key in _keys_for(asset, root):
            keymap[key].append(i)
    for idxs in keymap.values():
        for j in idxs[1:]:
            dsu.union(idxs[0], j)

    groups: Dict[int, List[Asset]] = defaultdict(list)
    for i, asset in enumerate(assets):
        groups[dsu.find(i)].append(asset)

    clusters = [_build_cluster(members, root) for members in groups.values()]
    clusters.sort(key=lambda c: (-c["size"], c.get("provider") or "", c["members"][0]))
    return clusters
