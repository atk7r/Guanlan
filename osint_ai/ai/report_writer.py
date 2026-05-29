"""Markdown 报告生成器。"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from osint_ai.error_log import ErrorRecord
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text, clean_value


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


HIGH_VALUE_KEYWORDS = (
    "login",
    "sso",
    "cas",
    "auth",
    "admin",
    "vpn",
    "oa",
    "portal",
    "api",
    "groupware",
    "统一认证",
    "身份认证",
    "认证",
    "登录",
    "管理",
    "系统",
    "集团ware",
    "集团",
    "图书馆",
)


def write_markdown_report(
    assets: Iterable[Asset],
    output_path: str,
    target: str | None = None,
    tasks: Iterable[dict[str, Any]] | None = None,
    errors: Iterable[ErrorRecord] | None = None,
    strategy_path: str | None = None,
) -> Path:
    items = [_normalize_asset(item) for item in assets]
    layers = _layer_assets(items)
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
        f"| 待验证 | {len(layers['pending'])} | FOFA/Quake 单源或 WAF 拦截 | 使用人工访问、DNS、证书和日志进一步确认 |",
        f"| 低质量 | {len(layers['low'])} | 非 WAF 403、404、证书不匹配或明显噪音 | 不作为高价值入口，必要时低频复核 |",
        "",
    ]

    lines.extend(_source_summary(items))
    lines.extend(_asset_table("## 3. 已确认可达资产", layers["confirmed"]))
    lines.extend(_asset_table("## 4. 待验证资产", layers["pending"]))
    lines.extend(_asset_table("## 5. 低质量资产", layers["low"]))
    lines.extend(_unreachable_section(layers["pending"] + layers["low"]))
    lines.extend(_high_value_section(layers["confirmed"]))
    lines.extend(_error_section(error_items, task_items))
    lines.extend(
        [
            "",
            "## 8. 后续建议",
            "",
            "- 优先处理“已确认可达”中的登录、认证、管理、VPN、OA、API 等入口。",
            "- “待验证”及不可达资产逐项见“5.1 不可达与受限资产分析”，按其中原因分析与建议复核。",
            "- “待验证”资产不要直接作为暴露面结论，应结合浏览器访问、证书、DNS、WAF 日志或主机归属复核。",
            "- “低质量”资产默认不纳入高价值入口，除非有业务方或日志证据补强。",
            "- 证书不匹配通常代表单源搜索命中或反代配置异常，应重点降低误报权重。",
            "",
        ]
    )

    output.write_text("\n".join(lines), encoding="utf-8")
    return output


def _layer_assets(items: list[Asset]) -> dict[str, list[Asset]]:
    layers = {"confirmed": [], "pending": [], "low": []}
    for item in sorted(items, key=lambda asset: asset.confidence, reverse=True):
        layer = _asset_layer(item)
        layers[layer].append(item)
    return layers


def _asset_layer(asset: Asset) -> str:
    status = _status(asset)
    title = clean_text((asset.metadata or {}).get("title"))
    tls_error = _tls_error(asset)
    is_waf = _is_waf(asset)
    sources = _source_set(asset)
    if "alive_probe" in sources and status in {200, 302, 401} and _meaningful_title(title):
        return "confirmed"
    if status == 404 or (status == 403 and not is_waf) or tls_error == "san_mismatch" or "噪音资产" in asset.tags:
        return "low"
    if asset.source in {"fofa", "quake"} or is_waf or "待验证" in asset.tags:
        return "pending"
    if asset.confidence >= 0.70:
        return "confirmed"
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


def _asset_table(title: str, items: list[Asset]) -> list[str]:
    lines = [
        title,
        "",
        "| 资产 | 状态码 | 标题 | 来源 | verified_by | tls_status | 标签 | 可信度 |",
        "|---|---:|---|---|---|---|---|---:|",
    ]
    for item in items:
        metadata = item.metadata or {}
        lines.append(
            "| {asset} | {status} | {title} | {source} | {verified_by} | {tls_status} | {tags} | {confidence:.2f} |".format(
                asset=_escape(item.asset),
                status=_status(item) or "",
                title=_escape(clean_text(metadata.get("title"))),
                source=_escape(item.source),
                verified_by=_escape(_verified_by(item)),
                tls_status=_escape(_tls_status(item)),
                tags=_escape(", ".join(item.tags)),
                confidence=item.confidence,
            )
        )
    if not items:
        lines.append("| 无 |  |  |  |  |  |  | 0.00 |")
    lines.append("")
    return lines


def _high_value_section(items: list[Asset]) -> list[str]:
    high_value = [item for item in items if _is_high_value(item)]
    lines = [
        "## 6. 高价值入口",
        "",
        "本章节只列“已确认可达”资产。",
        "",
        "| 资产 | 状态码 | 标题 | verified_by | tls_status | 可信度 |",
        "|---|---:|---|---|---|---:|",
    ]
    for item in high_value:
        lines.append(
            "| {asset} | {status} | {title} | {verified_by} | {tls_status} | {confidence:.2f} |".format(
                asset=_escape(item.asset),
                status=_status(item) or "",
                title=_escape(clean_text((item.metadata or {}).get("title"))),
                verified_by=_escape(_verified_by(item)),
                tls_status=_escape(_tls_status(item)),
                confidence=item.confidence,
            )
        )
    if not high_value:
        lines.append("| 无 |  |  |  |  | 0.00 |")
    lines.append("")
    return lines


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
    if asset.source in {"fofa", "quake"} or "待验证" in asset.tags:
        return (
            "为情报源（FOFA/Quake）数据且探测未确认存活，存在误报或资产已变更的可能",
            "人工浏览器访问核验；核对 DNS、证书与主机归属后再纳入结论",
        )
    return None


def _unreachable_section(items: list[Asset]) -> list[str]:
    """列出未确认可达资产的原因分析与处置建议。"""
    rows: list[tuple[Asset, str, str]] = []
    for item in items:
        analysis = _reachability_analysis(item)
        if analysis:
            rows.append((item, analysis[0], analysis[1]))
    lines = [
        "## 5.1 不可达与受限资产分析",
        "",
        "本章节针对未能确认可达（含 WAF 拦截、网络不可达、证书异常、情报源单源等）的资产，逐项给出原因分析与处置建议。",
        "",
        "| 资产 | 状态码 | tls_status | WAF | 原因分析 | 建议 |",
        "|---|---:|---|---|---|---|",
    ]
    for item, reason, suggestion in rows:
        lines.append(
            "| {asset} | {status} | {tls_status} | {waf} | {reason} | {suggestion} |".format(
                asset=_escape(item.asset),
                status=_status(item) or "",
                tls_status=_escape(_tls_status(item)),
                waf="是" if _is_waf(item) else "否",
                reason=_escape(reason),
                suggestion=_escape(suggestion),
            )
        )
    if not rows:
        lines.append("| 无 |  |  |  | 全部资产均已确认可达或无待分析项 |  |")
    lines.append("")
    return lines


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


def _verified_by(asset: Asset) -> str:
    return ", ".join(sorted(_source_set(asset)))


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
    lowered = title.lower()
    return bool(title) and lowered not in {"403 forbidden", "404 not found", "forbidden", "not found", "error"}


def _is_high_value(asset: Asset) -> bool:
    text = f"{asset.asset} {clean_text((asset.metadata or {}).get('title'))} {' '.join(asset.tags)}".lower()
    return any(keyword.lower() in text for keyword in HIGH_VALUE_KEYWORDS)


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
