"""HTML 网络资产测绘架构图渲染器。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from osint_ai.ai.report_writer import _fallback_classification, _layer_assets, _load_classification_or_fallback
from osint_ai.normalizers.bridge import assets_for_report
from osint_ai.normalizers.cluster import cluster_assets
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text


STATUS_META = {
    "ok": {"icon": "✅", "name": "已确认可达", "desc": "本轮 alive_probe 返回 200/302/401 且标题有意义", "className": "asset-ok"},
    "pending": {"icon": "🟡", "name": "待验证", "desc": "FOFA/Quake/zerozone/hunter 单源或 WAF 拦截，待人工核验", "className": "asset-pending"},
    "noise": {"icon": "⛔", "name": "低质量", "desc": "非 WAF 的 403/404、证书不匹配或明显噪音", "className": "asset-noise"},
}
HIGH_VALUE_ICON = "⭐"
HIGH_VALUE_META = {
    "icon": HIGH_VALUE_ICON,
    "name": "高价值/需重点关注",
    "desc": "认证、VPN、管理后台、财务、邮件、管理端口、真实IP 等含敏感信息或管理功能的资产",
}


def render_asset_map_html(
    payload: dict[str, Any],
    output_path: str | Path,
    classification_path: str | Path | None = None,
    classification: dict[str, Any] | None = None,
) -> Path:
    """根据 collect payload 和可选 AI 分类渲染单文件 HTML 架构图。"""
    assets = assets_for_report(payload)
    target = str(payload.get("target") or "unknown")
    classification_payload, _ = _load_classification_or_fallback(assets, target, classification, classification_path)
    if classification_payload is None:
        classification_payload = _fallback_classification(assets, target)
    data = _build_map_data(target, assets, classification_payload)
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(_html_document(data), encoding="utf-8")
    return output


def _build_map_data(target: str, assets: list[Asset], classification: dict[str, Any]) -> dict[str, Any]:
    layers = _layer_assets(assets)
    layer_by_asset = {asset.asset: name for name, layer_assets in layers.items() for asset in layer_assets}
    asset_by_value = {asset.asset: asset for asset in assets}
    categories = [item for item in classification.get("categories", []) if isinstance(item, dict)]
    classified_assets = [item for item in classification.get("assets", []) if isinstance(item, dict)]
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in classified_assets:
        grouped.setdefault(str(item.get("category_id") or "uncategorized"), []).append(item)

    colors = ["blue", "yellow", "green", "purple", "red", "orange", "cyan", "gray"]
    side_ownership = {"third_party", "unrelated"}
    html_categories: list[dict[str, Any]] = []
    for index, category in enumerate(categories):
        cid = str(category.get("id") or f"category_{index}")
        title = str(category.get("name") or cid)
        # 第三方/旁站归属的资产只在右侧侧栏出现，避免与类目卡片重复且状态打架。
        members = [
            item
            for item in grouped.get(cid, [])
            if item.get("asset") and item.get("ownership") not in side_ownership
        ]
        if not members:
            continue
        html_categories.append(
            {
                "title": title,
                "color": colors[index % len(colors)],
                "icon": _category_icon(cid, title),
                "assets": [_map_asset(item, title, asset_by_value, layer_by_asset) for item in members],
            }
        )

    side_assets: list[dict[str, Any]] = []
    side_seen: set[str] = set()
    for item in classification.get("sidestations", []):
        if not isinstance(item, dict):
            continue
        value = str(item.get("asset") or "")
        if not value or value in side_seen:
            continue
        synthetic = {"asset": value, "category_id": "third_party", "reason": item.get("note") or ""}
        side_assets.append(_map_asset(synthetic, "第三方/旁站", asset_by_value, layer_by_asset))
        side_seen.add(value)
    for item in classified_assets:
        value = str(item.get("asset") or "")
        if value and value not in side_seen and item.get("ownership") in side_ownership:
            side_assets.append(_map_asset(item, "第三方/旁站", asset_by_value, layer_by_asset))
            side_seen.add(value)

    clusters = [
        {
            "type": "第三方托管" if c["cluster_type"] == "third_party_hosted" else "自建/本单位",
            "provider": c.get("provider") or "",
            "size": c["size"],
            "evidence": "/".join(c.get("evidence", {}).keys()),
            "members": c["members"],
        }
        for c in cluster_assets(assets, target)
        if c["size"] > 1
    ]
    return {
        "org": classification.get("organization") or target,
        "categories": html_categories,
        "thirdParty": {"title": "第三方/旁站·非本校", "assets": side_assets},
        "clusters": clusters,
        "notes": [
            "本图基于已知资产分类整理，便于安全评估与渗透测试。",
            "建议优先关注“高价值资产”中的系统与端口。",
            "侧线“第三方/旁站”不属于本校，建议排除或单独验证。",
        ],
    }


def _map_asset(
    classified: dict[str, Any],
    category_title: str,
    asset_by_value: dict[str, Asset],
    layer_by_asset: dict[str, str],
) -> dict[str, Any]:
    value = str(classified.get("asset") or "")
    asset = asset_by_value.get(value)
    meta = (asset.metadata if asset else {}) or {}
    return {
        "value": value,
        "status": _asset_status(classified, asset, layer_by_asset),
        "desc": _asset_desc(classified, category_title, asset),
        "realIps": [str(item) for item in (meta.get("real_ips") or [])][:5],
        "resolvedDomains": [str(item) for item in (meta.get("resolved_domains") or [])][:5],
        "highValue": bool(classified.get("is_high_value")) and str(classified.get("ownership") or "") not in {"third_party", "unrelated"},
    }


def _asset_status(classified: dict[str, Any], asset: Asset | None, layer_by_asset: dict[str, str]) -> str:
    """状态严格等于可达性分层，与 report.md（_layer_assets）同源，不掺业务高价值。"""
    value = str(classified.get("asset") or "")
    layer = layer_by_asset.get(value, "pending")
    return {"confirmed": "ok", "low": "noise"}.get(layer, "pending")


def _asset_desc(classified: dict[str, Any], category_title: str, asset: Asset | None) -> str:
    value = str(classified.get("asset") or "")
    category_id = str(classified.get("category_id") or "").lower()
    text = " ".join(
        [
            value,
            category_id,
            str(classified.get("reason") or ""),
            category_title,
            clean_text((asset.metadata or {}).get("title")) if asset else "",
            " ".join(asset.tags) if asset else "",
        ]
    ).lower()
    # 基础设施类目整体即真实 IP 段，业务关键词不参与，避免被 reason 里的 OA/支付等词带偏。
    if category_id in {"infrastructure", "infra"}:
        return "真实IP"
    if any(item in text for item in ("finance", "pay", "财务", "支付")):
        return "财务"
    if any(item in text for item in ("vpn", "webvpn", "sslvpn")):
        return "VPN"
    if any(item in text for item in ("sso", "cas", "passport", "idp", "auth", "login", "统一身份", "统一认证", "单点登录", "认证", "登录")):
        return "SSO"
    if any(item in text for item in ("admin", "manage", "console", "backend", "后台", "管理后台")):
        return "管理后台"
    if any(item in text for item in ("oa", "office", "办公")):
        return "OA"
    if any(item in text for item in ("hr", "人事")):
        return "人事"
    if "erp" in text:
        return "ERP"
    if "crm" in text:
        return "CRM"
    if any(item in text for item in ("mail", "mx", "exchange", "owa", "pmail", "邮件")):
        return "邮件"
    if category_id == "api" or any(item in text for item in ("api", "gateway", "esop", "网关")):
        return "API"
    if _looks_ip_asset(value):
        return "管理端口" if ":" in value.removeprefix("http://").removeprefix("https://") else "真实IP"
    if any(item in text for item in ("infra", "基础设施")):
        return "基础设施"
    if any(item in text for item in ("portal", "门户", "官网")):
        return "门户"
    return "业务系统"


def _looks_ip_asset(value: str) -> bool:
    text = value.removeprefix("http://").removeprefix("https://").split("/", 1)[0]
    host = text.split(":", 1)[0]
    parts = host.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def _category_icon(category_id: str, title: str) -> str:
    text = f"{category_id} {title}".lower()
    if any(item in text for item in ("portal", "门户", "官网")):
        return "🌐"
    if any(item in text for item in ("auth", "sso", "cas", "认证", "登录")):
        return "🔐"
    if any(item in text for item in ("academic", "教务", "招生", "教学")):
        return "🎓"
    if any(item in text for item in ("library", "图书馆")):
        return "📚"
    if any(item in text for item in ("department", "院系", "站群", "二级")):
        return "🏢"
    if any(item in text for item in ("oa", "办公", "职能")):
        return "💼"
    if "vpn" in text:
        return "🛡️"
    if any(item in text for item in ("infrastructure", "基础设施", "ip")):
        return "🗄️"
    if any(item in text for item in ("noise", "噪音", "误报")):
        return "📣"
    return "📦"


def _html_document(data: dict[str, Any]) -> str:
    data_json = json.dumps(data, ensure_ascii=False, indent=2)
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>网络资产测绘架构图</title>
  <style>
    :root {{ --bg:#f6f8fc; --ink:#0f172a; --muted:#64748b; --line:#1d3764; --shadow:0 10px 28px rgba(15,23,42,.08); --radius:8px; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; min-height:100vh; background:linear-gradient(180deg,#fbfdff 0%,var(--bg) 100%); color:var(--ink); font-family:"Microsoft YaHei","PingFang SC","Noto Sans CJK SC",Arial,sans-serif; }}
    .page {{ width:min(1500px,calc(100vw - 32px)); margin:0 auto; padding:18px 0 28px; }}
    .root-wrap {{ display:flex; justify-content:center; position:relative; padding-bottom:34px; }}
    .root-node {{ min-width:360px; max-width:720px; padding:16px 34px; border-radius:8px; background:linear-gradient(180deg,#102f63,#071b3d); color:#fff; text-align:center; font-size:28px; font-weight:800; letter-spacing:.02em; box-shadow:0 12px 28px rgba(7,27,61,.25); }}
    .root-wrap::after {{ content:""; position:absolute; left:50%; bottom:0; width:2px; height:34px; background:var(--line); transform:translateX(-50%); }}
    .map-area {{ position:relative; padding-top:28px; }}
    .map-area::before {{ content:""; position:absolute; left:6%; right:6%; top:0; height:2px; background:var(--line); opacity:.88; }}
    .main-grid {{ display:grid; grid-template-columns:minmax(0,1fr) 230px; gap:20px; align-items:start; }}
    .category-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:18px; align-items:start; }}
    .category-card {{ --theme:#2563eb; --theme-dark:#123f8c; --theme-soft:#eef6ff; position:relative; border:1px solid color-mix(in srgb,var(--theme),white 42%); border-radius:var(--radius); background:var(--theme-soft); box-shadow:var(--shadow); overflow:visible; }}
    .category-card::before {{ content:""; position:absolute; left:50%; top:-28px; width:2px; height:28px; background:var(--line); transform:translateX(-50%); }}
    .category-title {{ min-height:76px; display:flex; align-items:center; gap:10px; padding:14px; border-radius:7px 7px 0 0; background:linear-gradient(180deg,color-mix(in srgb,var(--theme),white 15%),var(--theme-dark)); color:#fff; font-weight:800; line-height:1.35; text-align:center; justify-content:center; }}
    .category-icon {{ width:30px; height:30px; display:inline-grid; place-items:center; border-radius:999px; background:rgba(255,255,255,.2); flex:0 0 auto; font-size:19px; }}
    .asset-list {{ display:flex; flex-direction:column; gap:7px; padding:10px; }}
    .asset-item {{ display:grid; grid-template-columns:22px minmax(0,1fr); align-items:center; gap:6px; min-height:36px; padding:7px 8px; border:1px solid color-mix(in srgb,var(--theme),white 35%); border-left-width:4px; border-radius:6px; background:rgba(255,255,255,.82); color:#111827; font-size:13px; line-height:1.3; box-shadow:0 2px 7px rgba(15,23,42,.04); }}
    .asset-value {{ overflow-wrap:anywhere; }}
    .asset-linkage {{ margin-top:2px; color:#475569; font-size:12px; overflow-wrap:anywhere; }}
    .status-icon {{ display:inline-grid; place-items:center; width:18px; height:18px; font-size:15px; line-height:1; }}
    .asset-ok {{ border-color:#22c55e; background:#f0fdf4; }} .asset-pending {{ border-color:#f59e0b; background:#fffbeb; }} .asset-noise {{ border-color:#9ca3af; background:#f8fafc; color:#475569; }}
    .third-party {{ margin-top:124px; border:2px dashed #ef4444; border-radius:var(--radius); background:rgba(255,255,255,.72); box-shadow:var(--shadow); overflow:hidden; }}
    .third-title {{ padding:12px 10px; background:#fff1f2; color:#b91c1c; font-weight:800; text-align:center; border-bottom:1px dashed #ef4444; line-height:1.35; }}
    .bottom-grid {{ display:grid; grid-template-columns:1.15fr .95fr 1fr; gap:20px; margin-top:32px; align-items:stretch; }}
    .info-box {{ border:1px solid #25436f; border-radius:var(--radius); background:rgba(255,255,255,.88); box-shadow:var(--shadow); overflow:hidden; }}
    .info-title {{ padding:13px 18px 8px; color:#102f63; font-weight:800; border-bottom:1px solid #cbd5e1; background:linear-gradient(180deg,rgba(239,246,255,.85),rgba(255,255,255,.7)); }}
    .legend-list,.high-list,.note-list {{ padding:12px 18px 16px; margin:0; }}
    .legend-row {{ display:grid; grid-template-columns:34px 150px 1fr; gap:8px; align-items:center; padding:9px 0; border-bottom:1px solid #e2e8f0; font-size:14px; }}
    .legend-row:last-child {{ border-bottom:0; }} .legend-name {{ font-weight:800; color:#111827; }} .legend-desc {{ color:#334155; line-height:1.45; }}
    .high-list {{ display:flex; flex-direction:column; gap:7px; }}
    .high-group-title {{ margin:4px 0 2px; padding:6px 8px; border-left:4px solid #102f63; border-radius:4px; background:#eff6ff; color:#102f63; font-size:13px; font-weight:800; }}
    .high-entry {{ display:grid; grid-template-columns:24px minmax(0,1fr); gap:7px; align-items:center; padding:7px 9px; border:1px solid #f59e0b; border-radius:6px; background:#fffbeb; color:#111827; font-size:13px; overflow-wrap:anywhere; }}
    .empty-high {{ color:var(--muted); font-size:14px; }} .note-list {{ padding-left:34px; color:#1f2937; line-height:1.7; font-size:14px; }}
    .theme-blue {{ --theme:#2563eb; --theme-dark:#17418f; --theme-soft:#eff6ff; }} .theme-yellow {{ --theme:#f59e0b; --theme-dark:#b45309; --theme-soft:#fffbeb; }} .theme-green {{ --theme:#16a34a; --theme-dark:#166534; --theme-soft:#f0fdf4; }} .theme-purple {{ --theme:#7c3aed; --theme-dark:#5b21b6; --theme-soft:#f5f3ff; }} .theme-red {{ --theme:#dc2626; --theme-dark:#991b1b; --theme-soft:#fef2f2; }} .theme-orange {{ --theme:#f97316; --theme-dark:#c2410c; --theme-soft:#fff7ed; }} .theme-cyan {{ --theme:#0891b2; --theme-dark:#155e75; --theme-soft:#ecfeff; }} .theme-gray {{ --theme:#64748b; --theme-dark:#334155; --theme-soft:#f8fafc; }}
    .cluster-area {{ margin-top:22px; }} .cluster-list {{ padding:10px 18px 14px; }} .cluster-row {{ padding:9px 0; border-bottom:1px solid #e2e8f0; }} .cluster-row:last-child {{ border-bottom:0; }} .cluster-row.tp {{ border-left:4px solid #ef4444; padding-left:10px; }} .cluster-head {{ font-weight:800; color:#102f63; font-size:14px; }} .cluster-ev {{ font-weight:400; color:#64748b; font-size:12px; }} .cluster-members {{ color:#334155; font-size:13px; margin-top:3px; overflow-wrap:anywhere; }}
    @media (max-width:1100px) {{ .main-grid,.bottom-grid {{ grid-template-columns:1fr; }} .third-party {{ margin-top:0; }} }}
  </style>
</head>
<body>
  <script>
    const data = {data_json};
  </script>
  <main class="page">
    <section class="root-wrap"><div class="root-node" id="orgName"></div></section>
    <section class="map-area"><div class="main-grid"><div class="category-grid" id="categoryGrid"></div><aside class="third-party" id="thirdParty"></aside></div></section>
    <section class="cluster-area"><div class="info-box"><div class="info-title">同源关联簇（资产架构：真实归属与基础设施分布）</div><div class="cluster-list" id="clusterList"></div></div></section>
    <section class="bottom-grid"><div class="info-box"><div class="info-title">图例说明</div><div class="legend-list" id="legendList"></div></div><div class="info-box"><div class="info-title" style="color:#dc2626;">高价值资产（优先级：高）</div><div class="high-list" id="highList"></div></div><div class="info-box"><div class="info-title">整体说明</div><ul class="note-list" id="noteList"></ul></div></section>
  </main>
  <script>
    const statusMeta = {json.dumps(STATUS_META, ensure_ascii=False)};
    const highValueMeta = {json.dumps(HIGH_VALUE_META, ensure_ascii=False)};
    const defaultIcons = {{ blue:"🌐", yellow:"🔐", green:"🎓", purple:"🏢", red:"💼", orange:"🛡️", cyan:"🗄️", gray:"📣" }};
    function el(tag, className, text) {{ const node = document.createElement(tag); if (className) node.className = className; if (text !== undefined) node.textContent = text; return node; }}
    function linkageLines(asset) {{ const lines = []; if (asset.realIps && asset.realIps.length) lines.push("真实IP: " + asset.realIps.join(", ")); if (asset.resolvedDomains && asset.resolvedDomains.length) lines.push("归属: " + asset.resolvedDomains.join(", ")); return lines; }}
    function makeAssetItem(asset) {{ const meta = statusMeta[asset.status] || statusMeta.noise; const item = el("div", `asset-item ${{meta.className}}`); item.appendChild(el("span", "status-icon", meta.icon)); const body = el("div", "asset-body"); body.appendChild(el("div", "asset-value", (asset.highValue ? "⭐ " : "") + asset.value)); linkageLines(asset).forEach(line => body.appendChild(el("div", "asset-linkage", line))); item.appendChild(body); return item; }}
    function renderCategories() {{ const grid = document.getElementById("categoryGrid"); grid.innerHTML = ""; data.categories.forEach(category => {{ const card = el("section", `category-card theme-${{category.color || "blue"}}`); const title = el("div", "category-title"); title.appendChild(el("span", "category-icon", category.icon || defaultIcons[category.color] || "📦")); title.appendChild(el("span", "", category.title)); card.appendChild(title); const list = el("div", "asset-list"); if (category.assets && category.assets.length) {{ category.assets.forEach(asset => list.appendChild(makeAssetItem(asset))); }} else {{ const empty = el("div", "asset-item asset-noise"); empty.appendChild(el("span", "status-icon", "⊝")); empty.appendChild(el("span", "asset-value", "暂无有效资产")); list.appendChild(empty); }} card.appendChild(list); grid.appendChild(card); }}); }}
    function renderThirdParty() {{ const box = document.getElementById("thirdParty"); box.innerHTML = ""; box.appendChild(el("div", "third-title", data.thirdParty.title)); const list = el("div", "asset-list"); (data.thirdParty.assets || []).forEach(asset => list.appendChild(makeAssetItem(asset))); box.appendChild(list); }}
    function renderLegend() {{ const legend = document.getElementById("legendList"); legend.innerHTML = ""; [highValueMeta, ...Object.values(statusMeta)].forEach(meta => {{ const row = el("div", "legend-row"); row.appendChild(el("span", "status-icon", meta.icon)); row.appendChild(el("span", "legend-name", meta.name)); row.appendChild(el("span", "legend-desc", meta.desc)); legend.appendChild(row); }}); }}
    const kindOrder = ["SSO","统一登录","VPN","远程接入","管理后台","管理端口","OA","财务","人事","ERP","CRM","邮件","API","真实IP","基础设施","业务系统","门户"];
    function kindRank(kind) {{ const index = kindOrder.indexOf(kind); return index === -1 ? kindOrder.length : index; }}
    function highValueGroups() {{ const local = data.categories.flatMap(category => (category.assets || []).filter(asset => asset.highValue).map(asset => ({{ ...asset, kind: asset.desc || category.title || "业务系统" }}))); const side = (data.thirdParty.assets || []).filter(asset => asset.highValue).map(asset => ({{ ...asset, kind: asset.desc || "业务系统" }})); const sorter = (left, right) => kindRank(left.kind) - kindRank(right.kind) || String(left.value || "").localeCompare(String(right.value || "")); return [{{ title:"本校/本单位资产", assets:local.sort(sorter) }}, {{ title:data.thirdParty.title || "第三方/旁站·非本单位", assets:side.sort(sorter) }}]; }}
    function renderHighList() {{ const highList = document.getElementById("highList"); highList.innerHTML = ""; const groups = highValueGroups().filter(group => group.assets.length); if (!groups.length) {{ highList.appendChild(el("div", "empty-high", "暂无高价值资产。")); return; }} groups.forEach(group => {{ highList.appendChild(el("div", "high-group-title", group.title)); group.assets.forEach(asset => {{ const meta = statusMeta[asset.status] || statusMeta.noise; const row = el("div", "high-entry"); row.appendChild(el("span", "status-icon", meta.icon)); const realIp = asset.realIps && asset.realIps.length ? ` 真实IP: ${{asset.realIps.join(", ")}}` : ""; row.appendChild(el("span", "asset-value", `${{asset.value}}（${{asset.kind}}）${{realIp}}`)); highList.appendChild(row); }}); }}); }}
    function renderNotes() {{ const notes = document.getElementById("noteList"); notes.innerHTML = ""; (data.notes || []).forEach(note => notes.appendChild(el("li", "", note))); }}
    function renderClusters() {{ const box = document.getElementById("clusterList"); if (!box) return; box.innerHTML = ""; const clusters = data.clusters || []; if (!clusters.length) {{ box.appendChild(el("div", "empty-high", "无多成员同源簇。")); return; }} clusters.forEach(c => {{ const row = el("div", "cluster-row" + (c.type === "第三方托管" ? " tp" : "")); const head = el("div", "cluster-head", `${{c.type}}${{c.provider ? " · " + c.provider : ""}}（${{c.size}}）`); head.appendChild(el("span", "cluster-ev", " [" + c.evidence + "]")); row.appendChild(head); row.appendChild(el("div", "cluster-members", (c.members || []).slice(0, 8).join("、") + (c.size > 8 ? " …" : ""))); box.appendChild(row); }}); }}
    function render() {{ document.getElementById("orgName").textContent = data.org; document.title = `${{data.org}} - 网络资产测绘架构图`; renderCategories(); renderThirdParty(); renderClusters(); renderLegend(); renderHighList(); renderNotes(); }}
    render();
  </script>
</body>
</html>
"""
