"""AI 可读的测绘结果（攻击面清单）构建器。

把 collect JSON + 资产语义分类规整成一份**结构化侦察事实**（recon.json），供已授权的
AI 渗透 agent 读取来规划测试。只陈述「哪有什么、暴露了什么、值得核查什么」——不含任何
exploit / payload / 绕过步骤 / 口令爆破等攻击载荷。纯确定性，不调用 LLM。

数据来源：collect JSON（可达性 / IP / tls / server / tech / 端口）+ classification（业务类目 /
reachability_verdict / needs_human / 归属）+ cdn_bypass（保护 / 源站绕过结局）。
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from osint_ai.ai.report_writer import (
    _arch_rank,
    _asset_host,
    _asset_hostport,
    _classification_category_lookup,
    _classification_verdict_lookup,
    _ip_ownership,
    _layer_assets,
    _load_classification_or_fallback,
    _protection_markers,
    _root_domain,
    _status,
)
from osint_ai.normalizers.bridge import assets_for_report
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text, is_meaningful_title

# entry_type 关键词→入口类型（确定性映射，描述「是什么入口」，不含攻击手法）
_ENTRY_PATTERNS = [
    ("sso", re.compile(r"sso|cas|authx|passport|idp|oauth|统一认证|统一身份|认证中心", re.I)),
    ("vpn", re.compile(r"vpn|webvpn|ztna|sslvpn|远程接入", re.I)),
    ("admin", re.compile(r"admin|manage|console|backend|后台|管理端|管理界面|管理平台", re.I)),
    ("api", re.compile(r"/api|swagger|graphql|openapi|open-api|restful|接口服务", re.I)),
    ("mail", re.compile(r"\bmail\b|imap|pop3?|smtp|exchange|owa|webmail|邮件", re.I)),
    ("storage_console", re.compile(r"minio|oss[- ]?console|对象存储|存储控制台", re.I)),
    ("monitoring", re.compile(r"node[- ]?exporter|prometheus|grafana|zabbix|kibana|metrics|监控", re.I)),
    ("oa", re.compile(r"\boa\b|协同办公|办公平台", re.I)),
]
# 高关注入口类型（汇总进 entry_points 供 AG 优先核查）
_HIGH_INTEREST = {"sso", "vpn", "admin", "api", "storage_console", "monitoring"}
# 每类入口的核查提示（验证/防御口径：核查鉴权与暴露面，不写攻击步骤）
_ENTRY_NOTE = {
    "sso": "统一认证/SSO 入口：在授权范围内核验账号体系与会话管理是否健全。",
    "vpn": "远程接入入口：核验是否强制鉴权、有无未授权可访问面。",
    "admin": "管理/后台界面对外暴露：核查访问控制与鉴权是否到位。",
    "api": "API/接口入口：核查鉴权与接口文档（swagger 等）是否对外暴露。",
    "storage_console": "对象存储控制台对外暴露：核查是否未授权可访问、桶是否公开。",
    "monitoring": "监控/指标端点对外暴露：核查是否泄露内部主机/指标信息。",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _ownership_lookup(classification: Optional[dict]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in (classification or {}).get("assets", []):
        if isinstance(item, dict):
            key = _asset_hostport(item.get("asset"))
            if key and item.get("ownership"):
                out[key] = str(item["ownership"])
    return out


def _ip_index(assets: List[Asset]):
    ip_hosts: Dict[str, set] = {}
    host_ips: Dict[str, set] = {}
    ip_asset: Dict[str, Asset] = {}
    for asset in assets:
        meta = asset.metadata or {}
        if asset.asset_type == "ip":
            ip = str(asset.asset).strip()
            ip_asset[ip] = asset
            for dom in meta.get("resolved_domains") or []:
                dh = _asset_host(dom)
                if dh:
                    ip_hosts.setdefault(ip, set()).add(dh)
                    host_ips.setdefault(dh, set()).add(ip)
        else:
            host = _asset_host(asset.asset)
            for ip in meta.get("real_ips") or []:
                ip = str(ip).strip()
                if ip and host:
                    ip_hosts.setdefault(ip, set()).add(host)
                    host_ips.setdefault(host, set()).add(ip)
    return ip_hosts, host_ips, ip_asset


def _evidence(asset: Asset) -> Dict[str, Any]:
    meta = asset.metadata or {}
    ev = {
        "status": _status(asset),
        "title": clean_text(meta.get("title")) or None,
        "server": meta.get("server") or None,
        "tech": list(meta.get("products") or meta.get("tech") or [])[:8],
        "tls_san": list(meta.get("cert_sans") or [])[:8],
        "favicon_hash": meta.get("favicon_hash") or None,
        "port": meta.get("port"),
        "cdn_bypass": (meta.get("cdn_bypass") or {}).get("result") if isinstance(meta.get("cdn_bypass"), dict) else None,
    }
    return {key: value for key, value in ev.items() if value not in (None, [], "")}


def _entry_types(host: str, asset: Asset, category: Optional[str]) -> List[str]:
    meta = asset.metadata or {}
    blob = " ".join([
        host, str(clean_text(meta.get("title")) or ""), str(meta.get("server") or ""),
        str(category or ""), " ".join(str(t) for t in (asset.tags or [])),
    ])
    return [name for name, pat in _ENTRY_PATTERNS if pat.search(blob)]


def _asset_record(host: str, asset: Asset, host_ips: Dict[str, set],
                  category_lookup, verdict_lookup, ownership_lookup, root: str) -> Dict[str, Any]:
    key = _asset_hostport(host)
    verdict, reason = (verdict_lookup or {}).get(key, (None, None))
    category = (category_lookup or {}).get(key)
    meta = asset.metadata or {}
    ownership = ownership_lookup.get(key) or ("core" if root and (host == root or host.endswith("." + root)) else "unknown")
    return {
        "host": host,
        "url": str(asset.asset) if str(asset.asset).startswith(("http://", "https://")) else None,
        "ips": sorted(host_ips.get(host, [])),
        "ownership": ownership,
        "reachability": str(meta.get("reachability") or "pending"),
        "verdict": verdict,
        "needs_human": verdict == "needs_human",
        "reason": reason or None,
        "category": category,
        "entry_type": _entry_types(host, asset, category),
        "protection": _protection_markers(asset),
        "evidence": _evidence(asset),
    }


def _entry_points(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for rec in records:
        high = [t for t in rec["entry_type"] if t in _HIGH_INTEREST]
        if not high:
            continue
        out.append({
            "host": rec["host"],
            "types": high,
            "reachability": rec["reachability"],
            "status": rec["evidence"].get("status"),
            "title": rec["evidence"].get("title"),
            "note": " ".join(_ENTRY_NOTE[t] for t in high if t in _ENTRY_NOTE),
        })
    return out


def _verification_tasks(records: List[Dict[str, Any]], entry_points: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    tasks: List[Dict[str, Any]] = []
    for rec in records:
        if rec["needs_human"]:
            tasks.append({"host": rec["host"], "priority": "human",
                          "action": "人工终裁：" + (rec.get("reason") or "探测判不了，需人工确认可用性与归属。")})
    for entry in entry_points:
        tasks.append({"host": entry["host"], "priority": "review", "action": entry["note"]})
    return tasks


def build_recon(payload: Dict[str, Any], classification: Optional[dict] = None,
                classification_path: Optional[str] = None) -> Dict[str, Any]:
    """构建 AI 可读测绘结果（攻击面清单），纯确定性。"""
    assets = assets_for_report(payload)
    target = str(payload.get("target") or "unknown")
    classification_payload, _ = _load_classification_or_fallback(assets, target, classification, classification_path)
    category_lookup = _classification_category_lookup(classification_payload)
    verdict_lookup = _classification_verdict_lookup(classification_payload)
    ownership_lookup = _ownership_lookup(classification_payload)
    root = _root_domain(target)

    host_asset: Dict[str, Asset] = {}
    for asset in assets:
        if asset.asset_type not in ("domain", "url"):
            continue
        host = _asset_host(asset.asset)
        if host and (host not in host_asset or _arch_rank(asset) > _arch_rank(host_asset[host])):
            host_asset[host] = asset

    ip_hosts, host_ips, ip_asset = _ip_index(assets)

    # 孤儿 IP 服务：ip 型资产，有服务证据(状态码或有意义标题)，且未被任何域名记录的 real_ip 覆盖。
    # 否则「裸 IP 上的服务、无反解域名」(real_ip 发现) 会从攻击面清单彻底消失——既不在 assets
    # (只收 domain/url)，无域名时也不在 infrastructure(ip_hosts 要求有反解域名)。
    covered_ips = {
        str(ip).strip()
        for asset in host_asset.values()
        for ip in (asset.metadata or {}).get("real_ips") or []
    }
    orphan_ip_asset: Dict[str, Asset] = {}
    for asset in assets:
        if asset.asset_type != "ip":
            continue
        ip = _asset_host(asset.asset)
        if not ip or ip in covered_ips or ip in host_asset:
            continue
        if _status(asset) is None and not is_meaningful_title(clean_text((asset.metadata or {}).get("title"))):
            continue  # 无服务证据的纯 IP 节点留给 infrastructure，不当独立资产记录
        if ip not in orphan_ip_asset or _arch_rank(asset) > _arch_rank(orphan_ip_asset[ip]):
            orphan_ip_asset[ip] = asset
    for ip in orphan_ip_asset:
        host_ips.setdefault(ip, set()).add(ip)  # 孤儿 IP 记录的 ips 字段含自身

    record_hosts: Dict[str, Asset] = {**host_asset, **orphan_ip_asset}
    records = [
        _asset_record(host, record_hosts[host], host_ips, category_lookup, verdict_lookup, ownership_lookup, root)
        for host in sorted(record_hosts)
    ]
    infrastructure = []
    for ip in sorted(ip_hosts, key=lambda i: (-len(ip_hosts[i]), i)):
        meta = (ip_asset.get(ip).metadata or {}) if ip_asset.get(ip) else {}
        infrastructure.append({
            "ip": ip,
            "ownership": _ip_ownership(ip_asset.get(ip), ip_hosts[ip], root),
            "cdn": bool(meta.get("probable_cdn")),
            "host_count": len(ip_hosts[ip]),
            "hosts": sorted(ip_hosts[ip]),
        })

    entry_points = _entry_points(records)
    layers = _layer_assets(assets)
    return {
        "schema_version": "1.0",
        "target": target,
        "organization": (classification_payload or {}).get("organization") or target,
        "generated_at": _utc_now(),
        "stats": {
            "hosts": len(record_hosts),
            "confirmed": len(layers["confirmed"]),
            "pending": len(layers["pending"]),
            "low": len(layers["low"]),
            "ips": len(ip_hosts),
        },
        "infrastructure": infrastructure,
        "assets": records,
        "entry_points": entry_points,
        "needs_human": [rec["host"] for rec in records if rec["needs_human"]],
        "verification_tasks": _verification_tasks(records, entry_points),
    }
