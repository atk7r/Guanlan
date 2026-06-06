"""Markdown 报告生成器。"""

from __future__ import annotations

from collections import Counter
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from osint_ai.ai.ai_output_validation import validate_asset_classification
from osint_ai.error_log import ErrorRecord
from osint_ai.normalizers.cluster import cluster_assets
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text, clean_value, is_meaningful_title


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
) -> Path:
    items = [_normalize_asset(item) for item in assets]
    layers = _layer_assets(items)
    classification_payload, classification_note = _load_classification_or_fallback(items, target, classification, classification_path)
    category_lookup = _classification_category_lookup(classification_payload)
    high_value_lookup = _high_value_lookup(classification_payload)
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
        f"| 低质量 | {len(layers['low'])} | 非 WAF 403、404、证书不匹配或明显噪音 | 不作为高价值入口，必要时低频复核 |",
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
        )
    )
    lines.extend(_asset_table("## 5. 低质量资产", layers["low"], reachability_reason=True))
    lines.extend(_high_value_section(layers["confirmed"], high_value_lookup))
    lines.extend(_cluster_section(items, target))
    lines.extend(_wildcard_section(wildcard_clusters))
    lines.extend(_classification_sections(classification_payload, classification_note, layers))
    lines.extend(_error_section(error_items, task_items))
    lines.extend(
        [
            "",
            "## 8. 后续建议",
            "",
            "- 优先核验“已确认可达”中的登录/认证/管理/VPN/OA/API 入口。",
            "- “待验证”资产按表中“原因”列复核（浏览器访问、证书、DNS、WAF 日志或主机归属），不要直接当暴露面结论。",
            "- “低质量”资产默认不纳入高价值入口，除非有业务方或日志证据补强。",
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


def _layer_assets(items: list[Asset]) -> dict[str, list[Asset]]:
    layers = {"confirmed": [], "pending": [], "low": []}
    for item in sorted(items, key=lambda asset: asset.confidence, reverse=True):
        layer = _asset_layer(item)
        layers[layer].append(item)
    return layers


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
    if asset.confidence < 0.40:
        return "low"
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
            row.append(_escape(category_lookup.get(item.asset) or "未分类"))
        if reachability_reason:
            analysis = _reachability_analysis(item)
            row.append(_escape(analysis[0] if analysis else "情报源单源，待人工核验"))
        lines.append("| " + " | ".join(row) + " |")
    if not items:
        lines.append("| " + " | ".join(["无", *([""] * (len(headers) - 1))]) + " |")
    lines.append("")
    return lines


def _high_value_lookup(payload: dict[str, Any] | None) -> dict[str, bool]:
    """从分类结果计算高价值查找表：is_high_value 且归属非第三方/无关才算高价值。"""
    lookup: dict[str, bool] = {}
    for item in (payload or {}).get("assets", []):
        if not isinstance(item, dict):
            continue
        key = _asset_hostport(item.get("asset"))
        if not key:
            continue
        ownership = str(item.get("ownership") or "")
        lookup[key] = bool(item.get("is_high_value")) and ownership not in {"third_party", "unrelated"}
    return lookup


def _high_value_section(items: list[Asset], high_value_lookup: dict[str, bool] | None = None) -> list[str]:
    lookup = high_value_lookup or {}
    high_value = [item for item in items if lookup.get(_asset_hostport(item.asset))]
    lines = [
        "## 6. 高价值入口",
        "",
        "本章节只列“已确认可达”资产。",
        "",
        "| 资产 | 状态码 | 标题 | 来源 | tls_status | 关联 |",
        "|---|---:|---|---|---|---|",
    ]
    for item in high_value:
        lines.append(
            "| {asset} | {status} | {title} | {source} | {tls_status} | {linkage} |".format(
                asset=_escape(item.asset),
                status=_status(item) or "",
                title=_escape(clean_text((item.metadata or {}).get("title"))),
                source=_escape(item.source),
                tls_status=_escape(_tls_status(item)),
                linkage=_escape(_linkage_note(item)),
            )
        )
    if not high_value:
        lines.append("| 无 |  |  |  |  |  |")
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
    layers: dict[str, list[Asset]],
) -> list[str]:
    if classification is None:
        return []
    lines = _classification_table(classification, fallback_note)
    lines.extend(_architecture_asset_map_link())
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
        "core_assets": {"id": "core_assets", "name": "本校资产（兜底）", "is_high_value": False, "members": [], "rationale": "AI 未覆盖，确定性兜底归类为本单位资产，需复核业务语义。"},
        "third_party": {"id": "third_party", "name": "第三方旁站/非本校（兜底）", "is_high_value": False, "members": [], "rationale": "AI 未覆盖，确定性兜底识别为第三方/旁站，需复核归属。"},
        "noise": {"id": "noise", "name": "噪音（兜底）", "is_high_value": False, "members": [], "rationale": "AI 未覆盖，确定性兜底识别为低质量或噪音资产。"},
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
        high = False  # 兜底不臆断高价值，高价值仅由 AI 分类判定
        category["is_high_value"] = bool(category.get("is_high_value"))
        assets_list.append(
            {
                "asset": asset.asset,
                "category_id": category_id,
                "ownership": ownership,
                "is_high_value": high,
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
            "| 类目 | 成员数 | 代表资产 | 归属 | 是否高价值 | 说明 |",
            "|---|---:|---|---|---|---|",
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
        is_high = bool(category.get("is_high_value") or any(item.get("is_high_value") for item in members))
        lines.append(
            "| {name} | {count} | {members} | {ownership} | {high} | {rationale} |".format(
                name=_escape(category.get("name") or cid or "未分类"),
                count=len(members),
                members=_escape(", ".join(member_names[:3]) or "无"),
                ownership=_escape(", ".join(ownership) or "未知"),
                high="是" if is_high else "否",
                rationale=_escape(category.get("rationale") or ""),
            )
        )
    if not categories:
        lines.append("| 无 | 0 | 无 | 未知 | 否 | 无分类数据 |")
    lines.append("")
    return lines


def _architecture_asset_map_link() -> list[str]:
    return [
        "## 资产架构图",
        "",
        "资产架构图使用同目录生成的单文件 HTML：",
        "",
        "- [打开资产架构图 asset_map.html](asset_map.html)",
        "",
        "> `asset_map.html` 由 report-agent 同步生成，包含完整分类卡片、可达性状态、高价值清单与第三方/旁站区块；Markdown 报告不再重复渲染图形。",
        "",
    ]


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
        asset_value = str(item.get("asset") or "")
        if not asset_value:
            continue
        category_id = str(item.get("category_id") or "")
        result[asset_value] = categories.get(category_id, category_id or "未分类")
    return result


def _fallback_classification(items: list[Asset], target: str | None) -> dict[str, Any]:
    root = _root_domain(target)
    categories = [
        {"id": "core_assets", "name": "本校资产", "is_high_value": False, "members": [], "rationale": "域名归属目标根域或为目标相关基础设施。"},
        {"id": "third_party", "name": "第三方旁站/非本校", "is_high_value": False, "members": [], "rationale": "域名不属于目标根域，需人工复核归属。"},
        {"id": "noise", "name": "噪音", "is_high_value": False, "members": [], "rationale": "低质量、错误页或明显噪音资产。"},
    ]
    assets: list[dict[str, Any]] = []
    for item in items:
        category_id, ownership = _fallback_category(item, root)
        high = False  # 兜底不臆断高价值，高价值仅由 AI 分类判定
        categories_by_id = {category["id"]: category for category in categories}
        categories_by_id[category_id]["members"].append(item.asset)
        categories_by_id[category_id]["is_high_value"] = bool(categories_by_id[category_id]["is_high_value"])
        assets.append(
            {
                "asset": item.asset,
                "category_id": category_id,
                "ownership": ownership,
                "is_high_value": high,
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
