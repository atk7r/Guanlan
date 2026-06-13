"""Markdown 报告生成器。"""

from __future__ import annotations

from collections import Counter
import copy
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
from typing import Any, Iterable
import unicodedata
from urllib.parse import urlparse

from osint_ai.ai.ai_output_validation import validate_asset_classification
from osint_ai.error_log import ErrorRecord
from osint_ai.normalizers.cluster import cluster_assets
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text, clean_value, is_meaningful_title


def _compute_code_version() -> str:
    """对本模块源码取短哈希，作为报告生成代码的版本指纹。

    模块导入时计算一次。MCP 进程若仍跑改动前的旧模块，指纹保持旧值；`/mcp` 重连
    重新导入后指纹翻新——据此可从报告产物/响应判断运行的是不是最新代码（参见
    HANDOFF/MEMORY 记录的 MCP 旧代码问题）。
    """
    try:
        return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:12]
    except OSError:
        return "unknown"


CODE_VERSION = _compute_code_version()


# 网络层不可达原因码 -> (原因分析, 处置建议)
UNREACHABLE_REASONS: dict[str, tuple[str, str]] = {
    "timeout": (
        "连接超时未响应，可能为 WAF/防火墙限流、主机下线或网络不可达",
        "通过授权来源 IP 人工浏览器访问；降低探测频率后复测；确认主机与端口是否在线",
    ),
    "connection_reset": (
        "连接被重置（RST），疑似 WAF/IPS 主动阻断或服务异常",
        "改用授权来源 IP 或浏览器人工核验；调阅 WAF/IPS 日志确认是否拦截",
    ),
    "connection_refused": (
        "连接被拒绝，目标端口未开放或服务已停止",
        "确认端口与服务状态；尝试其它端口或协议后复测",
    ),
    "dns_failure": (
        "域名无法解析，可能已停用、仅内网解析或解析配置异常",
        "核对公网 DNS 记录；确认是否为内网资产；必要时通过授权 DNS 复核",
    ),
    "tls_error": (
        "TLS 握手失败，证书或协议异常导致无法建立可信连接",
        "结合证书信息判断归属；必要时人工核验证书链与服务配置",
    ),
    "unreachable": (
        "探测失败，未获得有效响应，原因未明确",
        "人工浏览器访问核验；结合 DNS、证书、主机归属综合判断",
    ),
}

# TLS 错误码 -> (原因分析, 处置建议)
TLS_REASONS: dict[str, tuple[str, str]] = {
    "san_mismatch": (
        "证书 SAN 与域名不匹配，疑似情报源单源命中或反代/CDN 证书复用",
        "降低误报权重；核对证书主体与真实归属后再决定是否纳入",
    ),
    "expired": (
        "证书已过期，服务可能疏于维护或已弃用",
        "人工确认服务是否仍在运营；过期资产降低优先级",
    ),
    "self_signed": (
        "自签名证书，常见于内部系统或测试环境",
        "结合标题与归属判断是否为内部/测试资产，谨慎对外披露",
    ),
    "protocol_error": (
        "TLS 协议异常，握手无法正常完成",
        "尝试降级协议或 http 访问核验；确认中间设备是否改写流量",
    ),
}


def write_markdown_report(
    assets: Iterable[Asset],
    output_path: str,
    target: str | None = None,
    tasks: Iterable[dict[str, Any]] | None = None,
    errors: Iterable[ErrorRecord] | None = None,
    strategy_path: str | None = None,
    summary: dict[str, Any] | None = None,
    verification_summary: dict[str, Any] | None = None,
    source_counts: dict[str, Any] | None = None,
    classification: dict[str, Any] | None = None,
    classification_path: str | Path | None = None,
    wildcard_clusters: list[dict[str, Any]] | None = None,
    zerozone_candidates: list[dict[str, Any]] | None = None,
    vpn_clusters: list[dict[str, Any]] | None = None,
    org_scope_candidates: list[dict[str, Any]] | None = None,
) -> Path:
    items = [_normalize_asset(item) for item in assets]
    classification_payload, classification_note = _load_classification_or_fallback(items, target, classification, classification_path)
    category_lookup = _classification_category_lookup(classification_payload)
    verdict_lookup = _classification_verdict_lookup(classification_payload)
    # 端口扫描折叠须避让 AI 研判，故先算 verdict_lookup 再分层（AI 发过话的端口不被折叠）
    layers = _layer_assets(items, verdict_lookup)
    error_items = _dedupe_errors(list(errors or []))
    task_items = list(tasks or [])
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    lines: list[str] = [
        "# 资产采集报告",
        "",
        "## 1. 基本信息",
        "",
        f"- 目标：{target or '未指定'}",
        f"- 执行时间：{datetime.now(timezone.utc).replace(microsecond=0).isoformat()}",
        f"- 代码版本：{CODE_VERSION}",
        f"- 使用策略：{strategy_path or '内置规则策略'}",
        f"- 已确认可达：{len(layers['confirmed'])}",
        f"- 待验证：{len(layers['pending'])}",
        f"- 低质量：{len(layers['low'])}",
        "",
        "## 2. 可信度分层摘要",
        "",
        "| 分层 | 数量 | 判定标准 | 建议 |",
        "|---|---:|---|---|",
        f"| 已确认可达 | {len(layers['confirmed'])} | alive_probe 返回 200/302/401 且标题有意义 | 优先纳入资产台账和重点防护面 |",
        f"| 待验证 | {len(layers['pending'])} | FOFA/Quake/zerozone/hunter 单源或 WAF 拦截 | 使用人工访问、DNS、证书和日志进一步确认 |",
        f"| 低质量 | {len(layers['low'])} | 非 WAF 403、404、证书不匹配或明显噪音 | 默认低频复核，必要时人工补强 |",
        "",
    ]

    lines.extend(_source_summary(items))
    lines.extend(_asset_table("## 3. 已确认可达资产", layers["confirmed"], show_linkage=True))
    lines.extend(
        _asset_table(
            "## 4. 待验证资产",
            layers["pending"],
            category_lookup=(category_lookup if classification_payload else None),
            reachability_reason=True,
            show_linkage=True,
            verdict_lookup=verdict_lookup,
        )
    )
    lines.extend(_asset_table("## 5. 低质量资产", layers["low"], reachability_reason=True, verdict_lookup=verdict_lookup))
    lines.extend(_needs_human_section(verdict_lookup, layers))
    lines.extend(_cluster_section(items, target))
    lines.extend(_wildcard_section(wildcard_clusters))
    lines.extend(_vpn_section(vpn_clusters))
    lines.extend(_zerozone_section(zerozone_candidates))
    lines.extend(_org_scope_section(org_scope_candidates))
    lines.extend(_classification_sections(classification_payload, classification_note, items, category_lookup, target))
    lines.extend(_error_section(error_items, task_items))
    lines.extend(
        [
            "",
            "## 8. 后续建议",
            "",
            "- 核验“已确认可达”中的登录/认证/管理/VPN/OA/API 等入口，按业务类目逐一确认。",
            "- “待验证”资产按表中“原因”列复核（浏览器访问、证书、DNS、WAF 日志或主机归属），不要直接当暴露面结论。",
            "- “低质量”资产默认低频复核，除非有业务方或日志证据补强。",
            "",
        ]
    )

    output.write_text("\n".join(lines), encoding="utf-8")
    return output


def _cluster_section(items: list[Asset], target: str | None) -> list[str]:
    """同源关联簇章节：按 cname/favicon/C段聚类，展示真实归属与基础设施分布（ARL 式）。"""
    if not target:
        return []
    multi = [c for c in cluster_assets(items, target) if c["size"] > 1]
    if not multi:
        return []
    lines = [
        "",
        "## 6. 同源关联簇（资产架构）",
        "",
        "> 按证书 SAN / favicon / cname / C段把资产聚成同源簇，揭示真实归属与基础设施分布；与业务类目正交。",
        "",
        "| 簇类型 | 归属/Provider | 规模 | 关联依据 | 成员（样例） |",
        "|---|---|---:|---|---|",
    ]
    for cluster in multi:
        ctype = "第三方托管" if cluster["cluster_type"] == "third_party_hosted" else "自建/本单位"
        provider = cluster.get("provider") or "—"
        evidence = "/".join(cluster.get("evidence", {}).keys()) or "—"
        members = ", ".join(cluster["members"][:4]) + (" …" if cluster["size"] > 4 else "")
        lines.append(f"| {ctype} | {_escape(provider)} | {cluster['size']} | {evidence} | {_escape(members)} |")
    lines.append("")
    return lines


def _wildcard_section(clusters: list[dict[str, Any]] | None) -> list[str]:
    """泛解析簇章节：展示被通配 DNS 收敛的噪音子域簇。"""
    if not clusters:
        return []
    lines = [
        "",
        "## 泛解析簇（通配 DNS 收敛）",
        "",
        "> 通配解析(*.zone)灌入的随机前缀子域已收敛为代表条目；下表为被塌缩的噪音簇。",
        "",
        "| 通配后缀 | 兜底状态 | 收敛子域数 | 样例成员 |",
        "|---|---:|---:|---|",
    ]
    for cluster in clusters:
        members = cluster.get("members") or []
        sample = ", ".join(members[:4]) + (" ..." if len(members) > 4 else "")
        count = cluster.get("count", len(members))
        lines.append(
            f"| {_escape(str(cluster.get('zone', '')))} | {cluster.get('catchall_status') or '-'} | {count} | {_escape(sample)} |"
        )
    lines.append("")
    return lines


def _vpn_section(clusters: list[dict[str, Any]] | None) -> list[str]:
    """VPN 网关簇章节：展示被折叠的零信任/WebVPN 反代隧道子域。"""
    if not clusters:
        return []
    lines = [
        "",
        "## VPN 网关簇（反代隧道折叠）",
        "",
        "> WebVPN/零信任网关（深信服 aTrust 等）把外部资源反代为大量 `<改写>.vpn.<root>` 隧道子域，"
        "全部解析到同一网关 IP。下表把它们折叠为「网关 + N 条隧道」，隧道子域不再逐条占用测绘清单。",
        "",
        "| VPN 后缀 | 网关 IP | 隧道数 | 同 IP 占比 | 样例隧道 |",
        "|---|---|---:|---:|---|",
    ]
    for cluster in clusters:
        members = cluster.get("members") or []
        sample = ", ".join(members[:3]) + (" ..." if len(members) > 3 else "")
        lines.append(
            f"| {_escape(str(cluster.get('suffix', '')))} | {_escape(str(cluster.get('gateway_ip', '')))} "
            f"| {cluster.get('tunnel_count', len(members))} | {cluster.get('ip_ratio', '-')} | {_escape(sample)} |"
        )
    lines.append("")
    return lines


_ZZ_RELATION_LABELS = {
    "supplementary": "已在核心资产中（补充来源）",
    "likely_target": "大概率属于目标（同网段/子域）",
    "org_match": "组织名匹配（疑似关联）",
    "cross_org_candidate": "疑似误报（跨组织，需裁定）",
}


def _zerozone_section(candidates: list[dict[str, Any]] | None) -> list[str]:
    """ZeroZone 关联情报候选章节：威胁情报源宽松关联带回的资产，与主采集隔离后按归属度分组。

    重点是 cross_org_candidate（疑似误报）——这些资产未匹配任何核心资产，需要 AI/人工裁定
    是否纳入。supplementary/likely_target/org_match 只给汇总计数，不撑大报告。
    """
    if not candidates:
        return []
    by_relation: dict[str, list[dict[str, Any]]] = {}
    for item in candidates:
        if not isinstance(item, dict):
            continue
        relation = str(item.get("zz_relation") or "cross_org_candidate")
        by_relation.setdefault(relation, []).append(item)

    lines = [
        "",
        "## ZeroZone 关联情报候选（需归属裁定）",
        "",
        "> ZeroZone 是威胁情报源，关联规则宽松（公司名/证书/备案号），易带回非目标组织资产。"
        "下列候选已与主采集资产隔离，按与核心资产的关联度分组；**疑似误报需 AI/人工裁定后再纳入**。",
        "",
        "| 关联度 | 数量 | 含义 |",
        "|---|---:|---|",
    ]
    for relation in ("supplementary", "likely_target", "org_match", "cross_org_candidate"):
        group = by_relation.get(relation)
        if group:
            lines.append(f"| {relation} | {len(group)} | {_ZZ_RELATION_LABELS.get(relation, relation)} |")
    lines.append("")

    cross_org = by_relation.get("cross_org_candidate") or []
    if cross_org:
        lines.extend(
            [
                "### 疑似误报清单（cross_org_candidate）",
                "",
                "| 资产 | 标题 | 风险分 | 关联依据 |",
                "|---|---|---:|---|",
            ]
        )
        for item in cross_org:
            asset = _escape(str(item.get("asset") or ""))
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            title = _escape(meta.get("title") or "")
            signals = item.get("zz_signals") if isinstance(item.get("zz_signals"), dict) else {}
            risk = signals.get("risk_score")
            risk_text = str(risk) if risk not in (None, "") else "-"
            evidence = item.get("zz_evidence") or []
            evidence_text = _escape(evidence[0]) if evidence else "未匹配任何核心资产"
            lines.append(f"| {asset} | {title} | {risk_text} | {evidence_text} |")
        lines.append("")
    return lines


def _org_scope_section(candidates: list[dict[str, Any]] | None) -> list[str]:
    """组织 scope 查询关联候选章节：FOFA org= / Quake org: 等带回的资产，与主采集隔离后按归属度分组。"""
    if not candidates:
        return []
    by_relation: dict[str, list[dict[str, Any]]] = {}
    for item in candidates:
        if not isinstance(item, dict):
            continue
        relation = str(item.get("relation") or "cross_org_candidate")
        by_relation.setdefault(relation, []).append(item)

    lines = [
        "",
        "## 组织 scope 查询关联候选（需归属裁定）",
        "",
        "> FOFA `org=` / Quake `org:` 等组织 scope 查询靠组织名召回，易带回旁站。其中属于/大概率"
        "属于目标的资产（supplementary/likely_target/org_match）已并入主台账正常探活；**下列为隔离的"
        "疑似旁站（cross_org_candidate），需 AI/人工裁定后再决定是否纳入**。",
        "",
        "| 关联度 | 数量 | 含义 |",
        "|---|---:|---|",
    ]
    for relation in ("supplementary", "likely_target", "org_match", "cross_org_candidate"):
        group = by_relation.get(relation)
        if group:
            lines.append(f"| {relation} | {len(group)} | {_ZZ_RELATION_LABELS.get(relation, relation)} |")
    lines.append("")

    cross_org = by_relation.get("cross_org_candidate") or []
    if cross_org:
        lines.extend(
            [
                "### 疑似误报清单（cross_org_candidate）",
                "",
                "| 资产 | 标题 | 来源 | 关联依据 |",
                "|---|---|---|---|",
            ]
        )
        for item in cross_org:
            asset = _escape(str(item.get("asset") or ""))
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            title = _escape(meta.get("title") or "")
            source = _escape(str(item.get("source") or ""))
            evidence = item.get("evidence") or []
            evidence_text = _escape(evidence[0]) if evidence else "未匹配任何核心资产"
            lines.append(f"| {asset} | {title} | {source} | {evidence_text} |")
        lines.append("")
    return lines


def _layer_assets(items: list[Asset], verdict_lookup: dict[str, tuple[str, str]] | None = None) -> dict[str, list[Asset]]:
    # 取消按 confidence 主观权重排序，改 asset 字母序（确定性、可复现）。
    # 分层后做展示去重：同一 host[:port] 的纯写法差异折叠为单行；低质量层再把
    # 同主机的情报源端口扫描噪音折叠成一条汇总行。计数与表格同源于此，天然一致。
    layers: dict[str, list[Asset]] = {"confirmed": [], "pending": [], "low": []}
    for item in items:
        layers[_asset_layer(item)].append(item)
    result: dict[str, list[Asset]] = {}
    for layer, members in layers.items():
        collapsed = _collapse_writestyle(members)
        if layer == "low":
            collapsed = _collapse_port_sweep(collapsed, verdict_lookup)
        result[layer] = sorted(collapsed, key=lambda asset: str(asset.asset))
    return result


def _display_rank(asset: Asset) -> tuple[int, int, str]:
    """折叠组内代表选取序：有意义标题优先，其次有状态码，再按资产名定序（确定性）。"""
    title = clean_text((asset.metadata or {}).get("title"))
    return (0 if _meaningful_title(title) else 1, 0 if _status(asset) is not None else 1, str(asset.asset))


def _merge_display_assets(members: list[Asset]) -> Asset:
    """把同一 host[:port] 的多个写法变体合并为一条展示资产：保留信息最全的代表，
    并合并标签与 真实IP/归属域名 关联字段，避免折叠丢信息。不改动原始 Asset。"""
    representative = copy.deepcopy(min(members, key=_display_rank))
    tags = list(representative.tags)
    for member in members:
        for tag in member.tags:
            if tag not in tags:
                tags.append(tag)
    representative.tags = tags
    metadata = dict(representative.metadata or {})
    for field_name in ("real_ips", "resolved_domains"):
        values = list(metadata.get(field_name) or [])
        for member in members:
            for value in (member.metadata or {}).get(field_name) or []:
                if value not in values:
                    values.append(value)
        if values:
            metadata[field_name] = values
    representative.metadata = metadata
    return representative


def _collapse_writestyle(items: list[Asset]) -> list[Asset]:
    """折叠同一 host[:port] 的纯写法差异（http/https/裸域名/url 形态）为单行。
    空键资产不折叠，保留为独立条目。"""
    groups: dict[str, list[Asset]] = {}
    order: list[str] = []
    extras: list[Asset] = []
    for item in items:
        key = _asset_hostport(item.asset)
        if not key:
            extras.append(item)
            continue
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(item)
    collapsed = [groups[key][0] if len(groups[key]) == 1 else _merge_display_assets(groups[key]) for key in order]
    return collapsed + extras


def _host_port(hostport: str) -> tuple[str, str | None]:
    """从 _asset_hostport 结果切出 (host, port)，IPv6 感知。

    纯 IP（含 IPv6，如 2001:db8::1）整体是 host、无端口，不能按冒号误切（否则多个
    不同 IPv6 会被当成同主机 "2001" 的不同端口而错折叠）；host:port / [ipv6]:port
    取末段数字为端口。
    """
    text = str(hostport or "")
    if not text:
        return "", None
    try:
        ipaddress.ip_address(text)
        return text, None
    except ValueError:
        pass
    host, sep, port = text.rpartition(":")
    if sep and port.isdigit():
        return host, port
    return text, None


def _is_noise_port(asset: Asset) -> bool:
    """情报源端口扫描噪音：带端口、无状态码、无有意义标题（IPv6 地址不算端口）。"""
    _, port = _host_port(_asset_hostport(asset.asset))
    if not port or _status(asset) is not None:
        return False
    return not _meaningful_title(clean_text((asset.metadata or {}).get("title")))


def _collapse_port_sweep(
    items: list[Asset],
    verdict_lookup: dict[str, tuple[str, str]] | None = None,
    min_ports: int = 4,
) -> list[Asset]:
    """把同一主机的大量无响应端口（情报源端口扫描噪音）折叠成一条汇总行。
    仅作用于低质量层；带状态码或有意义标题的端口仍逐条保留。

    避让 AI 自主性：凡 AI 给过正交研判（reachability_verdict）的端口一律豁免、
    逐条保留——代码只折叠 AI 完全沉默的无争议噪音，绝不吞掉 AI 的判定（含
    needs_human / likely_real 升级），AI 语义判断永远优先。
    """
    verdicts = verdict_lookup or {}

    def foldable(asset: Asset) -> bool:
        return _is_noise_port(asset) and _asset_hostport(asset.asset) not in verdicts

    groups: dict[str, list[Asset]] = {}
    for item in items:
        if foldable(item):
            host = _host_port(_asset_hostport(item.asset))[0]
            groups.setdefault(host, []).append(item)
    collapse_hosts = {host for host, members in groups.items() if len(members) >= min_ports}
    if not collapse_hosts:
        return items
    result: list[Asset] = []
    emitted: set[str] = set()
    for item in items:
        host = _asset_hostport(item.asset).split(":", 1)[0]
        if foldable(item) and host in collapse_hosts:
            if host in emitted:
                continue
            emitted.add(host)
            members = groups[host]
            result.append(
                Asset(
                    asset=f"{host}（{len(members)} 个无响应端口）",
                    asset_type="service",
                    source=members[0].source,
                    tags=sorted({tag for member in members for tag in member.tags}),
                    metadata={"port_sweep_count": len(members)},
                )
            )
        else:
            result.append(item)
    return result


def _asset_layer(asset: Asset) -> str:
    # normalized_assets 已带 bridge 回填的确定性可达性，直接采用；旧 assets 回退逐字段判定
    reach = (asset.metadata or {}).get("reachability")
    if reach in {"confirmed", "pending", "low"}:
        return reach
    status = _status(asset)
    title = clean_text((asset.metadata or {}).get("title"))
    tls_error = _tls_error(asset)
    is_waf = _is_waf(asset)
    sources = _source_set(asset)
    if "alive_probe" in sources and status in {200, 302, 401} and _meaningful_title(title):
        return "confirmed"
    if status == 404 or (status == 403 and not is_waf) or tls_error == "san_mismatch" or "噪音资产" in asset.tags:
        return "low"
    if asset.source in {"fofa", "quake", "zerozone", "hunter"} or is_waf or "待验证" in asset.tags:
        return "pending"
    # 取消 confidence<0.40 主观兜底：无确定性低质量信号(404/非WAF403/san_mismatch/噪音标签)时
    # 默认归待验证，全面性优先——不因主观分把边界资产弱化为低质量
    return "pending"


def _source_summary(items: list[Asset]) -> list[str]:
    by_source = Counter(item.source for item in items)
    lines = ["## 2.1 数据来源统计", "", "| 来源 | 数量 |", "|---|---:|"]
    for source, count in sorted(by_source.items()):
        lines.append(f"| {_escape(source)} | {count} |")
    if not by_source:
        lines.append("| 无 | 0 |")
    lines.append("")
    return lines


def _asset_table(
    title: str,
    items: list[Asset],
    *,
    category_lookup: dict[str, str] | None = None,
    reachability_reason: bool = False,
    show_linkage: bool = False,
    verdict_lookup: dict[str, tuple[str, str]] | None = None,
) -> list[str]:
    headers = ["资产", "状态码", "标题", "来源", "tls_status", "标签"]
    aligns = ["---", "---:", "---", "---", "---", "---"]
    if show_linkage:
        headers.append("关联")
        aligns.append("---")
    if category_lookup is not None:
        headers.append("业务类目")
        aligns.append("---")
    if reachability_reason:
        headers.append("原因")
        aligns.append("---")
    lines = [title, ""]
    lines.append("| " + " | ".join(headers) + " |")
    lines.append("|" + "|".join(aligns) + "|")
    for item in items:
        metadata = item.metadata or {}
        row = [
            _escape(item.asset),
            str(_status(item) or ""),
            _escape(clean_text(metadata.get("title"))),
            _escape(item.source),
            _escape(_tls_status(item)),
            _escape(", ".join(item.tags)),
        ]
        if show_linkage:
            row.append(_escape(_linkage_note(item)))
        if category_lookup is not None:
            row.append(_escape(category_lookup.get(_asset_hostport(item.asset)) or "未分类"))
        if reachability_reason:
            row.append(_escape(_reason_cell(item, verdict_lookup)))
        lines.append("| " + " | ".join(row) + " |")
    if not items:
        lines.append("| " + " | ".join(["无", *([""] * (len(headers) - 1))]) + " |")
    lines.append("")
    return lines


def _linkage_note(asset: Asset, max_items: int = 5) -> str:
    """域名→真实IP / IP→归属域名 的紧凑展示串。"""
    meta = asset.metadata or {}
    parts: list[str] = []
    ips = [str(item) for item in (meta.get("real_ips") or [])]
    domains = [str(item) for item in (meta.get("resolved_domains") or [])]
    if ips:
        shown = ", ".join(ips[:max_items]) + (" …" if len(ips) > max_items else "")
        parts.append(f"真实IP: {shown}")
    if domains:
        shown = ", ".join(domains[:max_items]) + (" …" if len(domains) > max_items else "")
        parts.append(f"归属: {shown}")
    return " ; ".join(parts)


def _reachability_analysis(asset: Asset) -> tuple[str, str] | None:
    """为未确认可达的资产给出（原因分析, 处置建议）；已确认可达返回 None。"""
    metadata = asset.metadata or {}
    status = _status(asset)
    tls_error = _tls_error(asset)
    is_waf = _is_waf(asset)
    sources = _source_set(asset)

    # 已确认可达，无需分析
    if "alive_probe" in sources and status in {200, 302, 401} and _meaningful_title(clean_text(metadata.get("title"))):
        return None

    reason_code = metadata.get("unreachable_reason")

    # 该 host 的探测已确认可达（对应 alive_probe 资产单独归入已确认章节），且无受限信号
    if (
        metadata.get("alive_probe_reachable") is True
        and not reason_code
        and not is_waf
        and status not in {403, 404}
        and tls_error not in TLS_REASONS
    ):
        return None

    # 网络层探测失败，已捕获明确原因码
    if reason_code:
        if reason_code == "tls_error" and tls_error in TLS_REASONS:
            return TLS_REASONS[tls_error]
        return UNREACHABLE_REASONS.get(str(reason_code), UNREACHABLE_REASONS["unreachable"])

    # 可达但被限制：WAF / 403 / 404 / 证书问题
    if is_waf and status == 403:
        return (
            "返回 403 且命中 WAF/云防护指纹，真实页面被拦截，无法确认业务内容",
            "通过授权来源 IP 或合法会话人工访问；调阅 WAF 日志确认拦截策略；必要时加白名单后复测",
        )
    if is_waf:
        return (
            "命中 WAF/云防护指纹，响应可能为防护页面而非真实业务内容",
            "人工访问核验真实页面；结合证书、ICP、主机归属判断资产归属",
        )
    if status == 403:
        return (
            "返回 403（非 WAF），访问被拒绝，可能需要鉴权或限定来源",
            "确认是否需要登录/内网来源；尝试携带合法凭证或已知路径复核",
        )
    if status == 404:
        return (
            "返回 404，目标路径不存在或服务已下线",
            "确认资产是否仍在使用；尝试根路径或其它端口复测",
        )
    if tls_error in TLS_REASONS:
        return TLS_REASONS[tls_error]

    # 情报源单源、未能确认存活
    if asset.source in {"fofa", "quake", "zerozone", "hunter"} or "待验证" in asset.tags:
        return (
            "为情报源（FOFA/Quake/zerozone/hunter）数据且探测未确认存活，存在误报或资产已变更的可能",
            "人工浏览器访问核验；核对 DNS、证书与主机归属后再纳入结论",
        )
    return None


def _classification_sections(
    classification: dict[str, Any] | None,
    fallback_note: str | None,
    items: list[Asset],
    category_lookup: dict[str, str] | None,
    target: str | None,
) -> list[str]:
    if classification is None:
        return []
    lines = _classification_table(classification, fallback_note)
    lines.extend(_architecture_section(items, category_lookup, target))
    return lines


def _load_classification_or_fallback(
    items: list[Asset],
    target: str | None,
    classification: dict[str, Any] | None,
    classification_path: str | Path | None,
) -> tuple[dict[str, Any] | None, str | None]:
    payload = classification
    if payload is None and classification_path:
        try:
            loaded = json.loads(Path(classification_path).read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                payload = loaded
            else:
                return _fallback_classification(items, target), "分类文件不是 JSON 对象，已使用确定性兜底分类。"
        except (OSError, json.JSONDecodeError) as exc:
            return _fallback_classification(items, target), f"分类文件读取失败（{exc.__class__.__name__}），已使用确定性兜底分类。"
    if payload is None:
        return None, None
    errors = validate_asset_classification(payload)
    if errors:
        return _fallback_classification(items, target), "AI 分类校验未通过，已使用确定性兜底分类：" + "；".join(errors[:5])
    return _merge_classification_with_fallback(payload, items, target)


def _merge_classification_with_fallback(
    payload: dict[str, Any],
    items: list[Asset],
    target: str | None,
) -> tuple[dict[str, Any], str | None]:
    """以采集资产为全集，AI 分类只叠加语义；AI 未覆盖的资产用确定性兜底补齐。

    AI 分类残缺时（只分类了部分主机），保证报告分类表与 asset_map 始终覆盖全部
    采集主机入口，避免资产凭空消失。合并是纯确定性的，不调用 LLM。
    """
    classified = [item for item in payload.get("assets", []) if isinstance(item, dict)]
    seen = {_asset_hostport(item.get("asset")) for item in classified if item.get("asset")}
    seen.discard("")
    covered_count = len(seen)
    missing: list[Asset] = []
    for asset in items:
        key = _asset_hostport(asset.asset)
        if not key or key in seen:
            continue
        seen.add(key)
        missing.append(asset)
    if not missing:
        return payload, None

    merged = copy.deepcopy(payload)
    root = _root_domain(target)
    categories = merged.get("categories")
    if not isinstance(categories, list):
        categories = merged["categories"] = []
    assets_list = merged.get("assets")
    if not isinstance(assets_list, list):
        assets_list = merged["assets"] = []
    sidestations = merged.get("sidestations")
    if not isinstance(sidestations, list):
        sidestations = merged["sidestations"] = []
    fallback_defs = {
        "core_assets": {"id": "core_assets", "name": "本校资产（兜底）", "members": [], "rationale": "AI 未覆盖，确定性兜底归类为本单位资产，需复核业务语义。"},
        "third_party": {"id": "third_party", "name": "第三方旁站/非本校（兜底）", "members": [], "rationale": "AI 未覆盖，确定性兜底识别为第三方/旁站，需复核归属。"},
        "noise": {"id": "noise", "name": "噪音（兜底）", "members": [], "rationale": "AI 未覆盖，确定性兜底识别为低质量或噪音资产。"},
    }
    categories_by_id = {str(item.get("id")): item for item in categories if isinstance(item, dict)}
    for asset in missing:
        category_id, ownership = _fallback_category(asset, root)
        category = categories_by_id.get(category_id)
        if category is None:
            category = dict(fallback_defs[category_id])
            categories.append(category)
            categories_by_id[category_id] = category
        members = category.setdefault("members", [])
        if isinstance(members, list) and asset.asset not in members:
            members.append(asset.asset)
        assets_list.append(
            {
                "asset": asset.asset,
                "category_id": category_id,
                "ownership": ownership,
                "confidence": 0.4,
                "reason": "AI 分类未覆盖，确定性兜底补齐，需 AI 或人工复核业务语义。",
            }
        )
        if ownership in {"third_party", "unrelated"}:
            sidestations.append({"asset": asset.asset, "provider": "", "note": "AI 未覆盖，确定性兜底识别为第三方/旁站或非本校资产。"})
    note = f"AI 分类覆盖 {covered_count} 个主机入口，采集共 {len(seen)} 个；{len(missing)} 个未覆盖入口已确定性兜底补齐。"
    return merged, note


def _classification_table(classification: dict[str, Any], fallback_note: str | None) -> list[str]:
    assets = [item for item in classification.get("assets", []) if isinstance(item, dict)]
    assets_by_category: dict[str, list[dict[str, Any]]] = {}
    for item in assets:
        assets_by_category.setdefault(str(item.get("category_id") or ""), []).append(item)
    lines = [
        "## 资产语义分类(AI)",
        "",
        "本章节为 AI 业务语义分类，与前文可达性分层正交；是否可达仍以前文 alive_probe 分层为准。",
    ]
    if fallback_note:
        lines.extend(["", f"> {fallback_note}"])
    lines.extend(
        [
            "",
            "| 类目 | 成员数 | 代表资产 | 归属 | 说明 |",
            "|---|---:|---|---|---|",
        ]
    )
    categories = [item for item in classification.get("categories", []) if isinstance(item, dict)]
    for category in categories:
        cid = str(category.get("id") or "")
        members = assets_by_category.get(cid, [])
        member_names = [str(item.get("asset") or "") for item in members if item.get("asset")]
        if not member_names:
            member_names = [str(item) for item in category.get("members", []) if item][:3]
        ownership = sorted({str(item.get("ownership") or "") for item in members if item.get("ownership")})
        lines.append(
            "| {name} | {count} | {members} | {ownership} | {rationale} |".format(
                name=_escape(category.get("name") or cid or "未分类"),
                count=len(members),
                members=_escape(", ".join(member_names[:3]) or "无"),
                ownership=_escape(", ".join(ownership) or "未知"),
                rationale=_escape(category.get("rationale") or ""),
            )
        )
    if not categories:
        lines.append("| 无 | 0 | 无 | 未知 | 无分类数据 |")
    lines.append("")
    return lines


_REACH_ICON = {"confirmed": "✅", "pending": "🟡", "low": "⛔"}
_REACH_SORT = {"confirmed": 0, "pending": 1, "low": 2}


def _disp_width(text: str) -> int:
    """显示宽度：CJK / 全角字符按 2 列，其余按 1 列（用于等宽 ASCII 对齐）。"""
    width = 0
    for ch in str(text):
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def _pad_disp(text: str, width: int) -> str:
    """按显示宽度左对齐补空格（超出则按显示宽度截断加 …）。"""
    text = str(text)
    if _disp_width(text) > width:
        out = ""
        used = 0
        for ch in text:
            w = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
            if used + w > width - 1:
                break
            out += ch
            used += w
        return out + "…" + " " * max(0, width - used - 1)
    return text + " " * (width - _disp_width(text))


def _truncate_disp(text: str, width: int) -> str:
    text = str(text)
    if _disp_width(text) <= width:
        return text
    out, used = "", 0
    for ch in text:
        w = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if used + w > width - 1:
            break
        out += ch
        used += w
    return out + "…"


def _protection_markers(asset: Asset | None) -> list[str]:
    """站点保护/绕过状态：WAF / CDN / 412 拦截 / 403 / 源站已绕过（确定性，供字符架构图标注）。"""
    if asset is None:
        return []
    meta = asset.metadata or {}
    tags = asset.tags or []
    marks: list[str] = []
    if "WAF" in tags or meta.get("waf_detected"):
        marks.append("WAF")
    if "cdn" in tags or meta.get("probable_cdn"):
        marks.append("CDN")
    status = _status(asset)
    if status == 412 and "WAF" not in marks:
        marks.append("412拦截")
    elif status == 403 and "WAF" not in marks:
        marks.append("403")
    cb = meta.get("cdn_bypass")
    if isinstance(cb, dict) and cb.get("result") == "matched":
        marks.append("源站已绕过")
    return marks


def _arch_rank(asset: Asset) -> int:
    meta = asset.metadata or {}
    score = 2 if asset.asset_type == "domain" else 0
    reach = meta.get("reachability")
    score += {"confirmed": 3, "pending": 1}.get(str(reach), 0)
    if _status(asset) is not None:
        score += 1
    return score


def _ip_ownership(ip_asset: Asset | None, hosts: set[str], root: str) -> str:
    meta = (ip_asset.metadata or {}) if ip_asset else {}
    if meta.get("probable_cdn"):
        return "CDN边缘"
    if root and any(h == root or h.endswith("." + root) for h in hosts):
        return "本校"
    return "外部"


def _host_line(host: str, asset: Asset | None, category_lookup: dict[str, str] | None) -> str:
    icon = _REACH_ICON.get(str((asset.metadata or {}).get("reachability")) if asset else "", "·")
    label = category_lookup.get(_asset_hostport(host)) if category_lookup else ""
    title = clean_text((asset.metadata or {}).get("title")) if asset else ""
    # AI 业务类目优先；兜底类目（信息量低）或缺类目时退用页面标题
    if (not label or "兜底" in str(label)) and title:
        label = title
    prot = _protection_markers(asset)
    prot_str = f"  〔{'·'.join(prot)}〕" if prot else ""
    return f"{icon} {_pad_disp(host, 34)} {_truncate_disp(label, 22)}{prot_str}".rstrip()


def _ascii_architecture(
    items: list[Asset], category_lookup: dict[str, str] | None, target: str | None,
    *, max_ips: int = 40, max_hosts: int = 25,
) -> list[str]:
    """按承载 IP 渲染资产分布字符图：哪个 IP 上有哪些站点、可达性 + 保护状态。"""
    root = _root_domain(target)
    host_asset: dict[str, Asset] = {}
    for asset in items:
        if asset.asset_type not in ("domain", "url"):
            continue
        host = _asset_host(asset.asset)
        if host and (host not in host_asset or _arch_rank(asset) > _arch_rank(host_asset[host])):
            host_asset[host] = asset
    ip_hosts: dict[str, set[str]] = {}
    host_has_ip: set[str] = set()
    ip_asset: dict[str, Asset] = {}
    for asset in items:
        meta = asset.metadata or {}
        if asset.asset_type == "ip":
            ip = str(asset.asset).strip()
            ip_asset[ip] = asset
            for dom in meta.get("resolved_domains") or []:
                dh = _asset_host(dom)
                if dh:
                    ip_hosts.setdefault(ip, set()).add(dh)
                    host_has_ip.add(dh)
        else:
            host = _asset_host(asset.asset)
            for ip in meta.get("real_ips") or []:
                ip = str(ip).strip()
                if ip and host:
                    ip_hosts.setdefault(ip, set()).add(host)
                    host_has_ip.add(host)

    out: list[str] = [f"{target or '目标'}", "│"]
    ips_sorted = sorted(ip_hosts, key=lambda ip: (-len(ip_hosts[ip]), ip))
    shown_ips = ips_sorted[:max_ips]
    no_ip = sorted(h for h in host_asset if h not in host_has_ip)

    def _emit_hosts(hosts: list[str], vbar: str) -> None:
        shown = hosts[:max_hosts]
        for idx, host in enumerate(shown):
            last = idx == len(shown) - 1 and len(hosts) <= max_hosts
            out.append(f"{vbar}{'└─' if last else '├─'} {_host_line(host, host_asset.get(host), category_lookup)}")
        if len(hosts) > max_hosts:
            out.append(f"{vbar}└─ … 还有 {len(hosts) - max_hosts} 个站点")

    for i, ip in enumerate(shown_ips):
        last_ip = i == len(shown_ips) - 1 and not no_ip
        hosts = sorted(ip_hosts[ip], key=lambda h: (_REACH_SORT.get(str((host_asset.get(h).metadata or {}).get("reachability")) if host_asset.get(h) else "", 9), h))
        own = _ip_ownership(ip_asset.get(ip), ip_hosts[ip], root)
        out.append(f"{'└─' if last_ip else '├─'} [IP] {ip}  {own} · {len(hosts)} 站点")
        _emit_hosts(hosts, "    " if last_ip else "│   ")
    if no_ip:
        out.append(f"└─ 未解析到 IP · {len(no_ip)} 站点")
        _emit_hosts(no_ip, "    ")
    if len(ips_sorted) > max_ips:
        out.append(f"（共 {len(ips_sorted)} 个承载 IP，已显示站点数最多的前 {max_ips} 个）")
    out.extend(["", "图例：✅已确认可达 🟡待验证 ⛔低质量 ；〔…〕为保护/绕过状态（WAF/CDN/412拦截/源站已绕过）"])
    return out


def _architecture_section(items: list[Asset], category_lookup: dict[str, str] | None, target: str | None) -> list[str]:
    lines = [
        "## 资产架构图",
        "",
        "下图按「承载 IP」展示资产分布与保护状态（哪个 IP 上有哪些站点、站点是否被保护）：",
        "",
        "```text",
    ]
    lines.extend(_ascii_architecture(items, category_lookup, target))
    lines.extend([
        "```",
        "",
        "完整可交互架构图见同目录单文件 HTML：[打开资产架构图 asset_map.html](asset_map.html)。",
        "",
    ])
    return lines


# AI 在待验证/低质量桶给的正交可达性研判标签（与确定性可达性分层正交，不改分层）
_VERDICT_LABELS = {
    "likely_real": "AI研判:疑似真实",
    "likely_noise": "AI研判:疑似噪音",
    "needs_human": "AI研判:待人工终裁",
}


def _classification_verdict_lookup(classification: dict[str, Any] | None) -> dict[str, tuple[str, str]]:
    """从分类结果取 {asset: (reachability_verdict, reason)}；无研判字段的资产不入表。"""
    result: dict[str, tuple[str, str]] = {}
    if not classification:
        return result
    for item in classification.get("assets", []):
        if not isinstance(item, dict):
            continue
        key = _asset_hostport(item.get("asset"))
        verdict = item.get("reachability_verdict")
        if not key or verdict not in _VERDICT_LABELS:
            continue
        result[key] = (str(verdict), str(item.get("reason") or ""))
    return result


def _cdn_bypass_note(asset: Asset) -> str:
    """CDN/WAF 绕过结局的确定性说明（绕过失败也呈现，供 AI 缺失时兜底）。"""
    cb = (asset.metadata or {}).get("cdn_bypass")
    if not isinstance(cb, dict):
        return ""
    result = str(cb.get("result") or "")
    if result == "no_candidates":
        return "CDN/WAF 后方未验证（无历史解析候选可试）"
    if result == "no_match":
        return f"CDN/WAF 绕过失败（试 {cb.get('candidates_tried', 0)} 个候选均非源站）"
    if result == "matched":
        return "CDN/WAF 已绕过（见疑似源站）"
    return ""


def _reason_cell(asset: Asset, verdict_lookup: dict[str, tuple[str, str]] | None) -> str:
    """待验证/低质量表“原因”列：优先 AI 正交研判 + 理由，回退确定性分析；附 CDN 绕过结局。"""
    parts: list[str] = []
    ai = (verdict_lookup or {}).get(_asset_hostport(asset.asset))
    det = _reachability_analysis(asset)
    det_reason = det[0] if det else None
    if ai:
        verdict, ai_reason = ai
        label = _VERDICT_LABELS.get(verdict, "AI研判")
        parts.append(f"{label}：{ai_reason}" if ai_reason else label)
    elif det_reason:
        parts.append(det_reason)
    cdn_note = _cdn_bypass_note(asset)
    if cdn_note and not any(cdn_note in part for part in parts):
        parts.append(cdn_note)
    return "；".join(parts) if parts else "情报源单源，待人工核验"


def _needs_human_section(verdict_lookup: dict[str, tuple[str, str]] | None, layers: dict[str, list[Asset]]) -> list[str]:
    """单列 AI 研判为 needs_human 的待验证/低质量资产，交人工终裁。

    仅在存在 AI 正交研判时渲染（兜底/无分类报告不产生该段，避免噪音）。
    """
    if not verdict_lookup:
        return []
    scope = {_asset_hostport(item.asset) for item in layers.get("pending", [])} | {_asset_hostport(item.asset) for item in layers.get("low", [])}
    rows = [
        (asset, reason)
        for asset, (verdict, reason) in (verdict_lookup or {}).items()
        if verdict == "needs_human" and asset in scope
    ]
    lines = ["## 5.1 待人工终裁（AI 研判）", "", "AI 在待验证/低质量桶中无法判定、需人工终裁的资产：", ""]
    if not rows:
        lines.append("- 无")
        lines.append("")
        return lines
    lines.append("| 资产 | AI 研判理由 |")
    lines.append("|---|---|")
    for asset, reason in sorted(rows):
        lines.append(f"| {_escape(asset)} | {_escape(reason or '需人工核验')} |")
    lines.append("")
    return lines


def _classification_category_lookup(classification: dict[str, Any] | None) -> dict[str, str]:
    if not classification:
        return {}
    categories = {
        str(item.get("id") or ""): str(item.get("name") or item.get("id") or "未分类")
        for item in classification.get("categories", [])
        if isinstance(item, dict)
    }
    result: dict[str, str] = {}
    for item in classification.get("assets", []):
        if not isinstance(item, dict):
            continue
        key = _asset_hostport(item.get("asset"))
        if not key:
            continue
        category_id = str(item.get("category_id") or "")
        result[key] = categories.get(category_id, category_id or "未分类")
    return result


def _fallback_classification(items: list[Asset], target: str | None) -> dict[str, Any]:
    root = _root_domain(target)
    categories = [
        {"id": "core_assets", "name": "本校资产", "members": [], "rationale": "域名归属目标根域或为目标相关基础设施。"},
        {"id": "third_party", "name": "第三方旁站/非本校", "members": [], "rationale": "域名不属于目标根域，需人工复核归属。"},
        {"id": "noise", "name": "噪音", "members": [], "rationale": "低质量、错误页或明显噪音资产。"},
    ]
    assets: list[dict[str, Any]] = []
    for item in items:
        category_id, ownership = _fallback_category(item, root)
        categories_by_id = {category["id"]: category for category in categories}
        categories_by_id[category_id]["members"].append(item.asset)
        assets.append(
            {
                "asset": item.asset,
                "category_id": category_id,
                "ownership": ownership,
                "confidence": 0.45,
                "reason": "确定性兜底分类，需 AI 或人工复核业务语义。",
            }
        )
    nodes = [
        {"id": "org", "label": target or "目标组织", "type": "org"},
        {"id": "core_assets", "label": "本校资产", "type": "domain_group"},
        {"id": "third_party", "label": "第三方旁站/非本校", "type": "domain_group"},
        {"id": "noise", "label": "噪音", "type": "domain_group"},
    ]
    edges = [
        {"from": "org", "to": "core_assets"},
        {"from": "org", "to": "third_party"},
        {"from": "org", "to": "noise"},
    ]
    for item in assets:
        edges.append({"from": item["category_id"], "to": f"asset:{item['asset']}"})
    return {
        "target": target or "",
        "organization": target or "",
        "categories": categories,
        "assets": assets,
        "architecture": {"nodes": nodes, "edges": edges},
        "sidestations": [
            {"asset": item["asset"], "provider": "", "note": "确定性兜底识别为第三方/旁站或非本校资产。"}
            for item in assets
            if item["ownership"] in {"third_party", "unrelated"}
        ],
    }


def _is_cdn_asset(asset: Asset) -> bool:
    """是否带 CDN/WAF 特征；cloud 不算（可能是真实主机）。"""
    cdn_type = str((asset.metadata or {}).get("cdn_type") or "").lower()
    if cdn_type in {"cdn", "waf"}:
        return True
    return any(str(tag).lower() == "cdn" for tag in asset.tags)


def _fallback_category(asset: Asset, root: str) -> tuple[str, str]:
    if "噪音资产" in asset.tags or _asset_layer(asset) == "low":
        return "noise", "unrelated"
    if asset.asset_type == "ip":
        meta = asset.metadata or {}
        if _is_cdn_asset(asset) or meta.get("probable_cdn"):
            return "third_party", "third_party"
        resolved = [str(domain).lower().rstrip(".") for domain in meta.get("resolved_domains", [])]
        if root and any(domain == root or domain.endswith(f".{root}") for domain in resolved):
            return "core_assets", "core"
        return "third_party", "third_party"
    host = _asset_host(asset.asset)
    if root and (host == root or host.endswith(f".{root}")):
        return "core_assets", "core"
    return "third_party", "third_party"


def _root_domain(target: str | None) -> str:
    value = str(target or "").strip().lower().rstrip(".")
    if value.startswith(("http://", "https://")):
        value = urlparse(value).hostname or ""
    return value


def _asset_host(value: str) -> str:
    text = str(value or "").strip().lower()
    if text.startswith(("http://", "https://")):
        return (urlparse(text).hostname or "").rstrip(".")
    return text.split("/", 1)[0].split(":", 1)[0].rstrip(".")


def _asset_hostport(value: str) -> str:
    """归一化为 host[:port]，作为合并去重键：纯写法差异（http:// 与裸域名、默认端口）合并，
    同主机不同端口（如管理端口）保留为独立入口。"""
    text = str(value or "").strip().lower().rstrip(".")
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        parsed = urlparse(text)
        host = (parsed.hostname or "").rstrip(".")
        try:
            port = parsed.port
        except ValueError:
            port = None
        return f"{host}:{port}" if port else host
    return text.split("/", 1)[0]


def _error_section(errors: list[ErrorRecord], tasks: list[dict[str, Any]]) -> list[str]:
    collectors = sorted({str(task.get("collector")) for task in tasks if task.get("collector")})
    lines = [
        "## 7. 执行情况",
        "",
        f"- 计划 collector：{', '.join(collectors) or '无'}",
        "",
        "| 模块 | 状态 | 原因 | 建议 |",
        "|---|---|---|---|",
    ]
    for item in errors:
        lines.append(f"| {_escape(item.collector)} | {_escape(item.status)} | {_escape(item.message)} | {_escape(item.suggestion)} |")
    if not errors:
        lines.append("| 无 | 正常 | 未记录错误或跳过项 | 无 |")
    lines.append("")
    return lines


def _source_set(asset: Asset) -> set[str]:
    sources = {asset.source}
    for item in (asset.raw or {}).get("merged_sources") or []:
        if isinstance(item, dict) and item.get("source"):
            sources.add(str(item["source"]))
    if asset.source == "alive_probe":
        sources.add("alive_probe")
    return sources


def _tls_status(asset: Asset) -> str:
    mapping = {
        None: "正常/未发现异常",
        "san_mismatch": "证书不匹配",
        "expired": "证书过期",
        "self_signed": "自签名",
        "protocol_error": "TLS协议异常",
    }
    return mapping.get(_tls_error(asset), str(_tls_error(asset)))


def _tls_error(asset: Asset) -> str | None:
    return asset.tls_error or (asset.metadata or {}).get("tls_error")


def _status(asset: Asset) -> int | None:
    value = (asset.metadata or {}).get("status_code")
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _is_waf(asset: Asset) -> bool:
    return bool((asset.metadata or {}).get("waf_detected") or "WAF" in asset.tags)


def _meaningful_title(title: str) -> bool:
    # 统一用 text_utils 的判定：空/错误页标题（403/404 及 5xx 网关/服务错误）均不算有意义。
    return is_meaningful_title(title)


def _dedupe_errors(errors: list[ErrorRecord]) -> list[ErrorRecord]:
    seen: set[tuple[str, str, str]] = set()
    result: list[ErrorRecord] = []
    for item in errors:
        key = (item.collector, item.status, item.message)
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def _normalize_asset(asset: Asset) -> Asset:
    asset.asset = clean_text(asset.asset)
    asset.metadata = clean_value(asset.metadata or {})
    asset.tags = [clean_text(tag) for tag in asset.tags if clean_text(tag)]
    return asset


def _escape(value: object) -> str:
    return clean_text(value).replace("|", "\\|").replace("\n", " ")
