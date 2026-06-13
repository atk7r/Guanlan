"""语义清洗、标签识别和资产质量评分。"""

from __future__ import annotations

import ipaddress
from typing import Iterable
from urllib.parse import urlparse

from osint_ai.schemas import Asset, dedupe_assets
from osint_ai.text_utils import clean_text, clean_value


RULES: list[tuple[str, tuple[str, ...]]] = [
    ("VPN", ("vpn", "ssl vpn", "anyconnect", "fortinet", "globalprotect", "pulse secure")),
    ("SSO", ("sso", "cas", "oauth", "openid", "login", "identity", "idp")),
    ("OA", ("oa", "office automation", "portal", "collaboration", "office")),
    ("GitLab", ("gitlab",)),
    ("Jenkins", ("jenkins",)),
    ("Harbor", ("harbor", "registry")),
    ("API", ("/api", "api.", "swagger", "openapi", "graphql")),
    ("开发环境", ("dev.", "-dev", "develop", "staging", "uat")),
    ("测试环境", ("test.", "-test", "qa.", "sandbox")),
]

WAF_FINGERPRINTS: dict[str, dict[str, tuple[str, ...]]] = {
    "磐云": {"headers": ("x-panyun-",), "body": ("云防护",)},
    "Cloudflare": {"headers": ("cf-ray", "cloudflare"), "body": ("cloudflare", "challenge")},
    "阿里云": {"headers": ("x-waf-", "yundun"), "body": ("yundun", "云盾")},
    "腾讯云": {"headers": ("stgw", "tencent-waf"), "body": ("tencent-waf",)},
    "长亭": {"headers": ("safeline", "chaitin"), "body": ("safeline", "chaitin")},
    "通用": {"headers": (), "body": ("云防护", "waf", "bot detection", "challenge")},
}

TLS_TAGS = {
    "san_mismatch": "证书不匹配",
    "expired": "证书过期",
    "self_signed": "自签名",
    "protocol_error": "TLS协议异常",
}


def clean_assets(assets: Iterable[Asset]) -> list[Asset]:
    """清洗一批资产，补充标签、canonical key 和动态评分。"""
    normalized: list[Asset] = []
    for asset in assets:
        asset.asset = clean_text(asset.asset)
        asset.metadata = clean_value(asset.metadata or {})
        tags = set(asset.tags)
        text = _haystack(asset)
        for tag, needles in RULES:
            if any(needle.lower() in text for needle in needles):
                tags.add(tag)
        if asset.asset.startswith("https://"):
            tags.add("HTTPS")
        if asset.metadata.get("probable_cdn"):
            tags.add("CDN")
        asset.metadata["canonical"] = canonical_asset(asset)
        asset.tags = sorted(tags)
        normalized.append(asset)

    cleaned: list[Asset] = []
    for asset in dedupe_assets(normalized):
        tags = set(asset.tags)
        tls_error = _tls_error(asset)
        if tls_error:
            asset.tls_error = tls_error
            asset.metadata["tls_error"] = tls_error
            tags.add(TLS_TAGS.get(tls_error, "TLS异常"))
        is_waf, vendor = _detect_waf(asset)
        if is_waf:
            tags.add("WAF")
            if vendor:
                tags.add(f"{vendor}WAF")
            asset.metadata["waf_detected"] = True
            asset.metadata["waf_vendor"] = vendor
        asset.tags = sorted(tags)
        # 确定性低质量/待验证打标（取消 asset_quality_score 主观评分驱动；标签由确定性信号决定）
        if _is_low_quality(asset, is_waf, tls_error):
            if is_waf:
                asset.tags = sorted((set(asset.tags) - {"噪音资产"}) | {"WAF", "待验证"})
            else:
                asset.tags = sorted(set(asset.tags) | {"噪音资产"})
        elif _needs_verification(asset):
            asset.tags = sorted(set(asset.tags) | {"待验证"})
        cleaned.append(asset)
    return cleaned


def _is_low_quality(asset: Asset, is_waf: bool, tls_error: str | None) -> bool:
    """确定性低质量判定（替代 asset_quality_score 的 confidence<0.40 噪音驱动）。

    只认确定性信号——证书 SAN 不匹配、404、非 WAF 的 403、明显错误页——不再用主观评分。
    WAF 拦截不算噪音（留待验证）。判定口径与 report 的 _asset_layer 一致。
    """
    metadata = asset.metadata or {}
    status_code = _status_int(metadata.get("status_code"))
    title = clean_text(metadata.get("title"))
    if tls_error == "san_mismatch":
        return True
    if status_code == 404:
        return True
    if status_code == 403 and not is_waf:
        return True
    if not is_waf and _looks_invalid(asset, title, status_code):
        return True
    return False


def canonical_asset(asset: Asset) -> str:
    value = asset.asset.strip().lower()
    parsed = urlparse(value)
    if parsed.scheme and parsed.netloc:
        host = parsed.hostname or parsed.netloc.split(":", 1)[0]
        title = clean_text((asset.metadata or {}).get("title")).lower()
        return f"{host}|{title}" if title else host
    if asset.asset_type == "ip" or _is_ip(value):
        return value
    title = clean_text((asset.metadata or {}).get("title")).lower()
    return f"{value}|{title}" if title else value


def _detect_waf(asset: Asset) -> tuple[bool, str | None]:
    metadata = asset.metadata or {}
    raw = asset.raw or {}
    headers = _flatten_headers(metadata.get("headers") or raw.get("headers") or {})
    body = " ".join(
        clean_text(value)
        for value in (
            metadata.get("body"),
            metadata.get("title"),
            metadata.get("server"),
            metadata.get("banner"),
            raw.get("body"),
            raw.get("banner"),
        )
        if value
    ).lower()
    for vendor, fingerprints in WAF_FINGERPRINTS.items():
        if any(marker.lower() in headers for marker in fingerprints.get("headers", ())):
            return True, vendor
        if any(marker.lower() in body for marker in fingerprints.get("body", ())):
            return True, vendor
    return False, None


def _flatten_headers(headers: object) -> str:
    if isinstance(headers, dict):
        return " ".join(f"{key}: {value}" for key, value in headers.items()).lower()
    return clean_text(headers).lower()


def _haystack(asset: Asset) -> str:
    metadata = asset.metadata or {}
    parts = [
        asset.asset,
        str(metadata.get("title") or ""),
        str(metadata.get("server") or ""),
        str(metadata.get("final_url") or ""),
        str(metadata.get("content_type") or ""),
        str(metadata.get("real_ip_signal") or ""),
    ]
    return " ".join(parts).lower()


def _source_set(asset: Asset) -> set[str]:
    sources = {asset.source}
    for item in (asset.raw or {}).get("merged_sources") or []:
        if isinstance(item, dict) and item.get("source"):
            sources.add(str(item["source"]))
    return sources


def _needs_verification(asset: Asset) -> bool:
    sources = _source_set(asset)
    is_waf, _ = _detect_waf(asset)
    return is_waf or (asset.source in {"fofa", "quake", "zerozone", "hunter"} and len(sources) == 1)


def _tls_error(asset: Asset) -> str | None:
    return asset.tls_error or (asset.metadata or {}).get("tls_error")


def _status_int(value: object) -> int | None:
    try:
        return int(value) if value is not None and value != "" else None
    except (TypeError, ValueError):
        return None


def _looks_invalid(asset: Asset, title: str, status_code: int | None) -> bool:
    lowered = f"{asset.asset} {title}".lower()
    # 401 不入此集合：401 是鉴权墙（auth wall），表示资源存在且需认证，属高关注暴露面，
    # 与 report._asset_layer 把 401 列为确认可达状态一致；不可当作无标题错误页打成噪音。
    if status_code in {400, 403, 404, 500, 502, 503, 504} and not title:
        return True
    return any(marker in lowered for marker in ("default backend", "page not found", "not found", "forbidden"))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
