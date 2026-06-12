"""组织关联型查询资产与主采集核心资产的交叉验证桥。

「组织 scope 查询」——ZeroZone `company==`、FOFA `org=`/`icp=`、Quake `org:`/`icp:`、
Hunter `as_org=` 等——关联规则宽松，靠组织名/备案号/证书主体召回，容易带回非目标组织的
跨域资产（如把别校邮箱、公网科普站关联进来）。本模块把这类资产与主采集核心资产（domain/
cert scope 产出）做比对，按确定性规则标注关联度（supplementary/likely_target/org_match/
cross_org_candidate），供 AI 在评估阶段裁定是否纳入。

两个入口共用同一比对核心 `_classify_org_relation`：
- `cross_reference_zerozone`：ZeroZone 候选，输出 zz_ 前缀字段（含 risk_score 等情报信号）。
- `cross_reference_org_scope`：FOFA/Quake/Hunter 的 org/icp 查询候选，输出中性 relation 字段。

输出均为标注后的资产字典列表，不进主资产池。
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from osint_ai.schemas import Asset


def _host_for_asset(asset: Asset) -> str:
    """从 Asset 对象中提取主机名（去协议、去端口、小写）。"""
    value = str(asset.asset or "").strip()
    if not value:
        return ""
    if value.startswith(("http://", "https://")):
        host = urlparse(value).hostname or ""
        return host.lower()
    return value.split("/", 1)[0].split(":", 1)[0].lower()


def _ip_net(ip_str: str) -> Optional[str]:
    """取 IP 的 /24 网段；非合法 IP 返回 None。"""
    try:
        network = ipaddress.ip_network(f"{ip_str}/24", strict=False)
        return str(network)
    except ValueError:
        return None


def _build_core_index(core_assets: List[Asset]) -> Dict[str, Any]:
    """从核心资产中构建多维索引，供交叉比对用。"""
    hosts: set[str] = set()
    ips: set[str] = set()
    ip_nets: set[str] = set()
    domains: set[str] = set()
    orgs: set[str] = set()
    all_hosts: set[str] = set()

    for asset in core_assets:
        host = _host_for_asset(asset)
        if host:
            all_hosts.add(host)
        meta = asset.metadata or {}

        if asset.asset_type == "domain":
            domain = str(asset.asset).strip().lower().rstrip(".")
            if domain:
                domains.add(domain)
                hosts.add(domain)
        elif asset.asset_type == "ip":
            ip = str(asset.asset).strip()
            if ip:
                ips.add(ip)
        elif asset.asset_type == "url":
            if host:
                hosts.add(host)

        # 收集 IP 索引：单个 meta.ip（探活前平台返回的 IP 也可用）+ DNS/real_ip 解析出的列表
        single_ip = str(meta.get("ip") or "").strip()
        if single_ip:
            ips.add(single_ip)
        for ip in meta.get("a_records") or meta.get("real_ips") or []:
            ip_str = str(ip).strip()
            if ip_str:
                ips.add(ip_str)

        # 收集组织名
        for org_field in ("owner_unit", "organization", "company"):
            org_val = meta.get(org_field)
            if org_val:
                orgs.add(str(org_val).strip().lower())

    # 从 IP 集合构建网段索引
    for ip in ips:
        net = _ip_net(ip)
        if net:
            ip_nets.add(net)

    return {
        "hosts": hosts,
        "ips": ips,
        "ip_nets": ip_nets,
        "domains": domains,
        "orgs": orgs,
        "all_hosts": all_hosts,
    }


def _check_org_overlap(zz_org: str, core_orgs: set[str]) -> bool:
    """检查 ZeroZone 资产的组织名是否与核心资产的组织名语义重叠。"""
    zz_org = zz_org.strip().lower()
    if not zz_org:
        return False
    for co in core_orgs:
        # 完全相等
        if zz_org == co:
            return True
        # 一方包含另一方（如 "成都理工大学" ⊂ "成都理工大学教务处"）
        if zz_org in co or co in zz_org:
            return True
        # 共享关键 token（避免过于宽泛的匹配）
        zz_tokens = set(zz_org.replace(" ", "").replace("（", "(").replace("）", ")").split("(")[0].split())
        co_tokens = set(co.replace(" ", "").replace("（", "(").replace("）", ")").split("(")[0].split())
        if len(zz_tokens & co_tokens) >= 2:
            return True
    return False


def _asset_org_name(meta: Dict[str, Any]) -> str:
    """从资产 metadata 抽组织名（覆盖 ZeroZone/FOFA/Quake/Hunter 各源字段）。"""
    return str(
        meta.get("owner_unit")
        or meta.get("organization")
        or meta.get("company")
        or meta.get("zz_company")
        or meta.get("zz_ssl_subject_org")
        or ""
    ).strip().lower()


def _classify_org_relation(
    asset: Asset,
    idx: Dict[str, Any],
    target: Optional[str],
    target_org: Optional[str],
) -> tuple[str, List[str]]:
    """比对核心：返回 (relation, evidence)。ZeroZone 与 org-scope 两个入口共用。"""
    meta = asset.metadata or {}
    host = _host_for_asset(asset)
    ip = str(meta.get("ip") or "").strip()
    org = _asset_org_name(meta)
    domain = str(asset.asset).strip().lower().rstrip(".")

    evidence: List[str] = []
    relation = "cross_org_candidate"

    # 1. host/域名精确匹配核心资产
    if host in idx["hosts"] or host in idx["domains"] or host in idx["all_hosts"] or domain in idx["domains"]:
        relation = "supplementary"
        evidence.append(f"host '{host}' 已在核心资产中")

    # 2. IP 精确匹配
    if relation != "supplementary" and ip and ip in idx["ips"]:
        relation = "supplementary"
        evidence.append(f"IP '{ip}' 已在核心资产中")

    # 3. IP 网段匹配（同 /24）
    if relation == "cross_org_candidate" and ip:
        net = _ip_net(ip)
        if net and net in idx["ip_nets"]:
            relation = "likely_target"
            evidence.append(f"IP '{ip}' 网段 '{net}' 与核心资产重叠")

    # 4. 域名后缀匹配目标
    if relation == "cross_org_candidate" and target:
        t = target.strip().lower().rstrip(".")
        if host.endswith("." + t) or domain.endswith("." + t) or host == t:
            relation = "likely_target"
            evidence.append(f"域名 '{host}' 属于目标域 '{t}' 的子域")

    # 5. 组织名匹配核心资产
    if relation == "cross_org_candidate" and _check_org_overlap(org, idx["orgs"]):
        relation = "org_match"
        evidence.append(f"组织名 '{org}' 与核心资产组织匹配")

    # 6. 目标组织辅助
    if relation == "cross_org_candidate" and target_org and _check_org_overlap(org, {target_org.lower()}):
        relation = "org_match"
        evidence.append(f"组织名 '{org}' 匹配目标组织 '{target_org}'")

    # 7. 仍为 cross_org_candidate 时补说明性 evidence
    if relation == "cross_org_candidate" and not evidence:
        unmatched: List[str] = []
        if host and host not in idx["all_hosts"]:
            unmatched.append("host")
        if ip and ip not in idx["ips"] and not (_ip_net(ip) and _ip_net(ip) in idx["ip_nets"]):
            unmatched.append("IP/网段")
        unmatched.append(f"组织名 '{org}'" if org else "组织名(缺失)")
        evidence.append(
            "未匹配任何核心资产的 " + "、".join(unmatched) + "；疑似组织 scope 查询带回的跨组织资产，需复核"
        )

    return relation, evidence


def cross_reference_zerozone(
    zz_assets: List[Asset],
    core_assets: List[Asset],
    *,
    target: Optional[str] = None,
    target_org: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """把 ZeroZone 归一资产与核心资产交叉比对，逐条标注 zz_relation/zz_evidence/zz_signals。

    输出带 zz_ 前缀字段（含 risk_score/leak 等情报信号），不进主资产池，供 AI 评估。
    """
    if not zz_assets:
        return []
    idx = _build_core_index(core_assets)
    results: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()
    for zz in zz_assets:
        meta = zz.metadata or {}
        key = _host_for_asset(zz) or zz.asset
        if key in seen_keys:
            continue
        seen_keys.add(key)
        relation, evidence = _classify_org_relation(zz, idx, target, target_org)
        entry = zz.to_dict()
        entry["zz_relation"] = relation
        entry["zz_evidence"] = evidence
        entry["zz_signals"] = {
            "risk_score": meta.get("zz_risk_score"),
            "leak": meta.get("zz_leak"),
            "counterfeit": meta.get("zz_counterfeit"),
            "accuracy": meta.get("zz_accuracy"),
        }
        results.append(entry)
    return results


def cross_reference_org_scope(
    org_assets: List[Asset],
    core_assets: List[Asset],
    *,
    source: str = "org_scope",
    target: Optional[str] = None,
    target_org: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """把组织 scope 查询（FOFA org=/Quake org: 等）的资产与核心资产交叉比对。

    与 ZeroZone 共用比对核心，但输出中性 relation/evidence/source 字段（无情报信号），
    不进主资产池，供 AI 裁定是否纳入；cross_org_candidate 为疑似跨组织误报。
    """
    if not org_assets:
        return []
    idx = _build_core_index(core_assets)
    results: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()
    for asset in org_assets:
        key = _host_for_asset(asset) or asset.asset
        if key in seen_keys:
            continue
        seen_keys.add(key)
        relation, evidence = _classify_org_relation(asset, idx, target, target_org)
        entry = asset.to_dict()
        entry["relation"] = relation
        entry["evidence"] = evidence
        entry["source"] = asset.source or source
        results.append(entry)
    return results


def split_org_scope_for_probe(
    org_assets: List[Asset],
    core_assets: List[Asset],
    *,
    target: Optional[str] = None,
    target_org: Optional[str] = None,
) -> tuple[List[Asset], List[Dict[str, Any]]]:
    """探活前分流 org-scope 资产：cross_org 隔离（不探活），其余并入主探活。

    组织 scope 查询（FOFA org= 等）既能发现本单位的关联资产（同网段/子域/组织名匹配），
    也会带回旁站。为了「每个真实资产都测试到」又「不让旁站污染主池」：
      - cross_org_candidate（host/IP/网段/组织名全不匹配核心）→ 隔离为候选 dict，不探活；
      - supplementary/likely_target/org_match（属于/大概率属于目标）→ 返回 Asset 并入探活。

    返回 (keep_assets, isolated_candidates)：
      keep_assets：并入主采集探活的 org 资产（Asset 列表）。
      isolated_candidates：隔离的疑似旁站候选（带 relation/evidence/source 的 dict）。
    """
    if not org_assets:
        return [], []
    idx = _build_core_index(core_assets)
    keep: List[Asset] = []
    isolated: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()
    for asset in org_assets:
        key = _host_for_asset(asset) or asset.asset
        if key in seen_keys:
            continue
        seen_keys.add(key)
        relation, evidence = _classify_org_relation(asset, idx, target, target_org)
        if relation == "cross_org_candidate":
            entry = asset.to_dict()
            entry["relation"] = relation
            entry["evidence"] = evidence
            entry["source"] = asset.source or "org_scope"
            isolated.append(entry)
        else:
            keep.append(asset)
    return keep, isolated
