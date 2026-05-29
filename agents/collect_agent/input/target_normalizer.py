"""目标标准化。"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b")

COMMON_SECOND_LEVELS = {"com", "net", "org", "edu", "gov", "ac", "co"}


def normalize_target(value: str, target_type: str) -> str:
    """把 URL/domain/IP/organization 统一成可进入 collect_agent 的目标。"""
    text = value.strip()
    if target_type == "url":
        host = urlparse(text).hostname or text
        return root_domain(host)
    if target_type == "domain":
        return root_domain(text)
    if target_type == "ip":
        return str(ipaddress.ip_address(text))
    return normalize_organization(text)


def root_domain(domain: str) -> str:
    """提取简化 root domain，不依赖外部 PSL。"""
    host = domain.strip().lower().rstrip(".")
    parts = [part for part in host.split(".") if part]
    if len(parts) <= 2:
        return host
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in COMMON_SECOND_LEVELS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def normalize_organization(value: str) -> str:
    """组织名标准化。"""
    return re.sub(r"\s+", " ", value.strip())


def canonical_key(normalized_target: str, target_type: str) -> str:
    """生成去重 key。"""
    return f"{target_type}:{normalized_target.lower()}"

