"""合规化基础：把各平台抽取出的派生字段 + 原始记录归一为统一 Asset。

设计：每平台 normalizer 只负责「原始记录 -> 派生字段 dict」，本模块负责
host/port 归一、canonical_key、products 去重、大文本截断、组装统一 Asset。
派生层落 metadata，原始全字段落 raw['sources_raw'][source]。纯函数。
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, urlsplit, urlunsplit

from osint_ai.schemas import Asset, source_confidence_for


WEB_DEFAULT_PORTS = {80, 443}
BODY_TRUNCATE = 2048  # sources_raw 中超长字符串截断长度


def clean_host(value: Any) -> str:
    """从 url / host / host:port 提取干净 host（去协议、路径、端口），小写。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        return (urlparse(text).hostname or "").lower()
    # 去掉路径后取首段；IPv6 字面量保留方括号内整体
    head = text.split("/", 1)[0]
    if head.startswith("["):
        return head.split("]", 1)[0].lstrip("[").lower()
    # 裸 IPv6 字面量（多冒号且能解析为 IP）整体保留，避免被当成 host:port 在首个冒号切断
    # （如 quake 的 ip="2001:250:4816:83::46" 曾被切成畸形资产 "2001"/unknown）
    if head.count(":") >= 2 and _is_ip(head):
        return head.lower()
    return head.split(":", 1)[0].lower()


def host_for_url(host: Any) -> str:
    """构造 URL authority 用：IPv6 字面量必须加方括号（https://[2001:db8::1]），
    否则 urlparse 会按冒号误切；普通 host/IPv4 原样返回。"""
    text = str(host or "")
    if text and ":" in text and not text.startswith("[") and _is_ip(text):
        return f"[{text}]"
    return text


def bracket_ipv6_url(url: Any) -> str:
    """集中守卫：把 URL authority 里的裸 IPv6 主机加方括号。

    各源 url 可能是平台原样透传（fofa/hunter/zerozone）或代码拼接（quake），
    任一处给出 `https://2001:db8::1` 这类未加括号的 IPv6 url，下游 urlparse 都会
    按冒号误切（曾把 IPv6 截成畸形资产 "2001"）。在 build 阶段统一收口，避免逐源打补丁。
    """
    text = str(url or "")
    if not text.startswith(("http://", "https://")):
        return text
    parsed = urlsplit(text)
    bracketed = host_for_url(parsed.netloc)
    if bracketed == parsed.netloc:
        return text
    return urlunsplit((parsed.scheme, bracketed, parsed.path, parsed.query, parsed.fragment))


def normalize_port(value: Any) -> Optional[int]:
    """端口转 int；空或非数字返回 None。"""
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def canonical_key(host: str, port: Optional[int]) -> str:
    """去重键：port 为空或 ∈{80,443} -> host；否则 host:port。"""
    host = (host or "").strip().lower()
    if port is None or port in WEB_DEFAULT_PORTS:
        return host
    return f"{host}:{port}"


def normalize_products(*groups: Any) -> List[str]:
    """把各源 product/component/app/server 归一成去重小写列表。

    每个 group 可为 str / list / dict / None；dict 取 name/product_name_cn/_en。
    """
    out: List[str] = []
    seen: set[str] = set()
    for group in groups:
        items = group if isinstance(group, list) else [group]
        for item in items:
            if isinstance(item, dict):
                item = item.get("name") or item.get("product_name_cn") or item.get("product_name_en")
            text = str(item or "").strip().lower()
            if text and text not in seen:
                seen.add(text)
                out.append(text)
    return out


def truncate_record(value: Any, max_len: int = BODY_TRUNCATE) -> Any:
    """递归截断原始记录中的超长字符串，保留结构与字段名（全字段保存的大文本例外）。"""
    if isinstance(value, str):
        if len(value) <= max_len:
            return value
        return value[:max_len] + f"...<truncated {len(value) - max_len} chars>"
    if isinstance(value, dict):
        return {key: truncate_record(val, max_len) for key, val in value.items()}
    if isinstance(value, list):
        return [truncate_record(item, max_len) for item in value]
    return value


def compact(data: Dict[str, Any]) -> Dict[str, Any]:
    """去掉空值（None/""/[]/{}），保留 0 / False。"""
    return {key: value for key, value in data.items() if value not in (None, "", [], {})}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _pick_form(derived: Dict[str, Any], host: str) -> tuple[str, str]:
    """决定主展示形态与类型：IP 优先判 ip（即便有 url），其次 url，再 domain。"""
    url = derived.get("url")
    has_url = bool(url and str(url).startswith(("http://", "https://")))
    if host and _is_ip(host):
        return (str(url) if has_url else host), "ip"
    if has_url:
        return str(url), "url"
    if host and "." in host:
        return host, "domain"
    return host or "", "unknown"


def build_normalized_asset(
    source: str,
    derived: Dict[str, Any],
    raw_record: Dict[str, Any],
    *,
    truncate_len: int = BODY_TRUNCATE,
) -> Asset:
    """组装统一 Asset：派生层 -> metadata，原始记录 -> raw['sources_raw'][source]。"""
    derived = dict(derived or {})
    host = clean_host(derived.get("host") or derived.get("ip") or derived.get("url") or "")
    raw_port = normalize_port(derived.get("port"))
    derived["host"] = host
    derived["canonical_key"] = canonical_key(host, raw_port)
    # metadata.port 与 canonical_key 口径一致：默认端口/无端口存 None，真实端口留在 sources_raw
    derived["port"] = None if (raw_port is None or raw_port in WEB_DEFAULT_PORTS) else raw_port
    derived["products"] = normalize_products(
        derived.get("products"), derived.get("product"), derived.get("component")
    )
    derived.pop("product", None)
    derived.pop("component", None)
    derived["sources"] = [source]
    if derived.get("url"):
        derived["url"] = bracket_ipv6_url(derived["url"])

    asset_value, asset_type = _pick_form(derived, host)
    tags = list(derived.get("tags") or [])
    # last_seen 由 Asset.last_seen 承载(去重时取 max)，不留在 metadata 当标量字段(否则多源时间差会误判为 conflict)
    last_seen = derived.pop("last_seen", None)

    asset = Asset(
        asset=asset_value,
        asset_type=asset_type,
        source=source,
        raw={"sources_raw": {source: [truncate_record(raw_record, truncate_len)]}},
        tags=tags,
        confidence=source_confidence_for(source),
        source_confidence=source_confidence_for(source),
        metadata=compact(derived),
    )
    if last_seen:
        asset.last_seen = str(last_seen)
    return asset
