"""从文本记录中提取目标。"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from agents.collect_agent.input.target_normalizer import canonical_key, normalize_target


URL_RE = re.compile(r"(?i)\bhttps?://[^\s,;，；)）\]]+")
DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CJK_RE = re.compile(r"[\u4e00-\u9fff]")


def parse_targets(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """提取并去重 domain/url/ip/organization/mixed 目标。"""
    targets: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records:
        line = str(record.get("text") or "").strip()
        if not line:
            continue
        for item in _parse_line(line, record):
            key = canonical_key(item["normalized_target"], item["target_type"])
            if key in seen:
                continue
            seen.add(key)
            targets.append(item)
    return targets


def _parse_line(line: str, record: dict[str, Any]) -> list[dict[str, Any]]:
    urls = URL_RE.findall(line)
    ips = [ip for ip in IP_RE.findall(line) if _valid_ip(ip)]
    domains = [domain for domain in DOMAIN_RE.findall(line) if domain not in {url.split("/")[2].lower() for url in urls if "://" in url}]
    org_text = _organization_part(line, urls + domains + ips)
    source_type = "mixed" if (org_text and (urls or domains or ips)) else str(record.get("source_type") or "text")
    results: list[dict[str, Any]] = []

    for raw in urls:
        results.append(_target(raw, "url", source_type, org_text, 0.98))
    for raw in domains:
        results.append(_target(raw, "domain", source_type, org_text, 0.95))
    for raw in ips:
        results.append(_target(raw, "ip", source_type, org_text, 0.9))
    if not results and _looks_like_org(line):
        results.append(_target(line, "organization", "organization", line, 0.7))
    return results


def _target(raw_value: str, target_type: str, source_type: str, target_name: str, confidence: float) -> dict[str, Any]:
    return {
        "raw_value": raw_value,
        "normalized_target": normalize_target(raw_value, target_type),
        "target_name": target_name,
        "target_type": "domain" if target_type == "url" else target_type,
        "source_type": source_type,
        "confidence": confidence,
    }


def _organization_part(line: str, tokens: list[str]) -> str:
    text = line
    for token in tokens:
        text = text.replace(token, " ")
    text = re.sub(r"\s+", " ", text).strip(" ,;，；")
    return text if _looks_like_org(text) else ""


def _looks_like_org(value: str) -> bool:
    text = value.strip()
    if len(text) < 2:
        return False
    if CJK_RE.search(text):
        return True
    words = text.split()
    return len(words) >= 2 and all(any(char.isalpha() for char in word) for word in words)


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False

