"""CDN 源站绕过。

对 httpx 标记为 CDN/WAF 的域名，复用 real_ip 已算出的带外候选 IP（历史解析），
用 host-bound 探测（强制 Host 头 + SNI）逐个验证，命中边缘响应特征则判定为疑似源站。

判据参考 ARL/shuize：favicon hash 相等为强信号，title 相等且状态码一致为次强信号。
当前 A 记录是 CDN 边缘 IP，不作为候选，避免拿边缘 IP 自比造成假阳。
代码本身不调用 LLM，只做确定性的事实比对。
"""

from __future__ import annotations

import logging
from urllib.parse import urlparse
from typing import Dict, List, Optional, Tuple

from osint_ai.collectors.httpx_probe import httpx_probe_hostbound
from osint_ai.config import Settings
from osint_ai.schemas import Asset, NEUTRAL_CONFIDENCE


logger = logging.getLogger(__name__)

CDN_MARKERS = {"cdn", "waf"}


def _host(value: str) -> str:
    value = str(value or "").strip()
    if not value:
        return ""
    if value.startswith(("http://", "https://")):
        return (urlparse(value).hostname or "").lower()
    return value.split("/", 1)[0].split(":", 1)[0].lower()


def _is_cdn_alive(asset: Asset) -> bool:
    cdn_type = str((asset.metadata or {}).get("cdn_type") or "").lower()
    return cdn_type in CDN_MARKERS


def _edge_profiles(alive_assets: List[Asset]) -> Dict[str, dict]:
    """按域名收集 CDN/WAF 边缘响应特征；同域优先保留带 favicon 的记录。"""
    edges: Dict[str, dict] = {}
    for asset in alive_assets:
        if not _is_cdn_alive(asset):
            continue
        metadata = asset.metadata or {}
        domain = _host(str(asset.asset))
        if not domain:
            continue
        scheme = "https" if str(asset.asset).startswith("https://") else "http"
        profile = {
            "scheme": scheme,
            "status_code": metadata.get("status_code"),
            "title": str(metadata.get("title") or "").strip(),
            "favicon_hash": str(metadata.get("favicon_hash") or "").strip(),
            "cdn_name": metadata.get("cdn_name"),
        }
        prev = edges.get(domain)
        if prev is None or (not prev.get("favicon_hash") and profile["favicon_hash"]):
            edges[domain] = profile
    return edges


def _candidate_ips(domain: str, real_ip_assets: List[Asset]) -> List[str]:
    """取该域名的带外候选 IP：历史解析 IP，排除当前 A 记录（CDN 边缘）。"""
    historical: set[str] = set()
    current: set[str] = set()
    for asset in real_ip_assets:
        metadata = asset.metadata or {}
        if str(metadata.get("target") or "").lower().rstrip(".") != domain.rstrip("."):
            continue
        historical.update(str(ip) for ip in metadata.get("historical_ips", []) if ip)
        current.update(str(ip) for ip in metadata.get("current_a_records", []) if ip)
    return sorted(historical - current)


def _match_basis(edge: dict, probe_meta: dict) -> Optional[str]:
    """比对源站候选与边缘响应，返回命中依据；不命中返回 None。

    已取消置信度权重数字：favicon_hash 与 title+status 两类命中平等呈现，依据写入资产
    metadata 的 match_basis，由后续 AI/人工裁定，不再用主观分预先排序/筛选。
    """
    edge_favicon = str(edge.get("favicon_hash") or "").strip()
    probe_favicon = str(probe_meta.get("favicon_hash") or "").strip()
    if edge_favicon and probe_favicon and edge_favicon == probe_favicon:
        return "favicon_hash"

    edge_title = str(edge.get("title") or "").strip()
    probe_title = str(probe_meta.get("title") or "").strip()
    status_match = _status(edge.get("status_code")) == _status(probe_meta.get("status_code"))
    if edge_title and probe_title and edge_title == probe_title and status_match:
        return "title+status"
    return None


def _status(value: object) -> Optional[int]:
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def cdn_bypass(
    alive_assets: List[Asset],
    real_ip_assets: List[Asset],
    settings: Settings,
) -> Tuple[List[Asset], Dict[str, dict]]:
    """对 CDN/WAF 域名验证候选源站。

    返回 (命中的 source="cdn_bypass" 源站资产, 每个 CDN/WAF 域名的绕过结局)。结局
    `outcomes[domain]` 含 `result`：``matched``（找到疑似源站）/``no_match``（试了候选
    但都不是源站）/``no_candidates``（无历史候选可试，绕过未真正发起）。绕过失败（后两种）
    是「探测判不了」的确定性证据，供 AI 在待验证/低质量桶研判，需 human 终裁的单列。
    无 pd httpx 或无候选 IP 时安静降级——origins 为空、outcomes 仍如实记录结局。
    """
    edges = _edge_profiles(alive_assets)
    if not edges:
        return [], {}

    origins: List[Asset] = []
    outcomes: Dict[str, dict] = {}
    seen: set[str] = set()
    for domain, edge in edges.items():
        candidates = _candidate_ips(domain, real_ip_assets)
        outcome = {
            "fronted": True,
            "cdn_name": edge.get("cdn_name"),
            "candidates_tried": len(candidates),
            "attempted": bool(candidates),
            "result": "no_candidates",
        }
        outcomes[domain] = outcome
        if not candidates:
            continue
        scheme = edge.get("scheme") or "https"
        targets = [f"{scheme}://{ip}" for ip in candidates]
        probes, _ = httpx_probe_hostbound(targets, host=domain, settings=settings)
        matched = False
        for probe in probes:
            probe_meta = probe.metadata or {}
            ip = _host(str(probe.asset))
            basis = _match_basis(edge, probe_meta)
            if basis is None:
                continue
            matched = True
            key = f"{domain}|{ip}"
            if key in seen:
                continue
            seen.add(key)
            origins.append(
                Asset(
                    asset=ip,
                    asset_type="ip",
                    source="cdn_bypass",
                    raw={},
                    tags=["CDN 绕过", "疑似源站"],
                    confidence=NEUTRAL_CONFIDENCE,
                    metadata={
                        "target": domain,
                        "cdn_name": edge.get("cdn_name"),
                        "match_basis": basis,
                        "edge_status_code": edge.get("status_code"),
                        "edge_title": edge.get("title"),
                        "edge_favicon_hash": edge.get("favicon_hash"),
                        "origin_status_code": probe_meta.get("status_code"),
                        "origin_title": probe_meta.get("title"),
                        "origin_favicon_hash": probe_meta.get("favicon_hash"),
                        "forced_host": domain,
                    },
                )
            )
        outcome["result"] = "matched" if matched else "no_match"
    return origins, outcomes
