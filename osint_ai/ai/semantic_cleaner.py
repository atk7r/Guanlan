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
        asset.tags = sorted(tags)
        asset.confidence = asset_quality_score(asset)
        if asset.confidence < 0.40:
            if is_waf:
                asset.tags = sorted((set(asset.tags) - {"噪音资产"}) | {"WAF", "待验证"})
            else:
                asset.tags = sorted(set(asset.tags) | {"噪音资产"})
        elif _needs_verification(asset):
            asset.tags = sorted(set(asset.tags) | {"待验证"})
        cleaned.append(asset)
    return cleaned


def asset_quality_score(asset: Asset) -> float:
    """根据来源、状态码、标题、TLS、WAF 和交叉验证信号计算 0~1 质量分。"""
    score = float(asset.confidence or 0.5)
    metadata = asset.metadata or {}
    status_code = _status_int(metadata.get("status_code"))
    title = clean_text(metadata.get("title"))
    server = clean_text(metadata.get("server"))
    redirect_chain = metadata.get("redirect_chain") or []
    sources = _source_set(asset)
    is_waf, vendor = _detect_waf(asset)
    tls_error = _tls_error(asset)

    if asset.source == "alive_probe" and status_code and 200 <= status_code < 400:
        score += 0.30
    if asset.asset.startswith("https://") or metadata.get("tls", {}).get("https"):
        score += 0.10
    if title and _has_meaningful_title(title):
        score += 0.10
    if metadata.get("favicon_hash"):
        score += 0.05
    if server:
        score += 0.05

    if sources >= {"fofa", "quake"}:
        score += 0.15
    if _has_third_party_source(sources) and "alive_probe" in sources:
        score += 0.20
    if asset.source in {"fofa", "quake", "zerozone", "hunter"} and len(sources) == 1:
        score -= 0.15

    if tls_error == "san_mismatch":
        score -= 0.50
    elif tls_error == "expired":
        score -= 0.30
    elif tls_error == "self_signed":
        score -= 0.20

    if status_code == 403:
        score -= 0.10 if is_waf else 0.30
    if status_code == 404:
        score -= 0.50
    if not title and asset.asset_type == "url":
        score -= 0.20
    if metadata.get("probable_cdn") or "CDN" in asset.tags:
        score -= 0.20
    if isinstance(redirect_chain, list) and len(redirect_chain) > 5:
        score -= 0.10
    if not is_waf and _looks_invalid(asset, title, status_code):
        score -= 0.40

    if asset.source == "alive_probe":
        score = max(score, 0.90 if status_code and 200 <= status_code < 400 else 0.45)
    if asset.source == "quake":
        score = min(score, 0.70)
        if not is_waf and (status_code in {403, 404} or not title):
            score = min(score, 0.39)
    if asset.source in {"zerozone", "hunter"} and len(sources) == 1:
        score = min(score, 0.69)
    if tls_error == "san_mismatch":
        score = min(score, 0.50)

    if is_waf:
        asset.metadata["waf_detected"] = True
        asset.metadata["waf_vendor"] = vendor

    return max(0.0, min(1.0, score))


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


def _has_third_party_source(sources: set[str]) -> bool:
    return bool(sources & {"fofa", "quake"})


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


def _has_meaningful_title(title: str) -> bool:
    lowered = title.lower()
    if lowered in {"403 forbidden", "404 not found", "error", "forbidden", "not found"}:
        return False
    return len(title) >= 2


def _looks_invalid(asset: Asset, title: str, status_code: int | None) -> bool:
    lowered = f"{asset.asset} {title}".lower()
    if status_code in {400, 401, 403, 404, 500, 502, 503, 504} and not title:
        return True
    return any(marker in lowered for marker in ("default backend", "page not found", "not found", "forbidden"))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
