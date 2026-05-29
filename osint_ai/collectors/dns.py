"""DNS 解析采集器。

提供 A 记录、CNAME 解析和基础 CDN 判断。该模块只使用系统 DNS 能力，
不访问第三方接口，也不读取采集凭证。
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from typing import Callable, Dict, List, TypeVar

from osint_ai.config import Settings
from osint_ai.schemas import Asset


logger = logging.getLogger(__name__)
T = TypeVar("T")

CDN_CNAME_KEYWORDS = (
    "akamai",
    "cloudflare",
    "cloudfront",
    "fastly",
    "cdn",
    "edgekey",
    "edgesuite",
    "trafficmanager",
    "alicdn",
    "tencent",
    "qiniudn",
    "wsdvs",
)

CDN_ASN_HINTS = (
    "13.",
    "23.",
    "104.",
    "172.64.",
    "172.65.",
    "172.66.",
    "172.67.",
)


def _call_with_timeout(func: Callable[[], T], timeout: float, label: str, target: str, fallback: T) -> T:
    """Run blocking system DNS calls with a wall-clock timeout."""
    previous_timeout = socket.getdefaulttimeout()

    def _wrapped() -> T:
        socket.setdefaulttimeout(timeout)
        try:
            return func()
        finally:
            socket.setdefaulttimeout(previous_timeout)

    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_wrapped)
    try:
        return future.result(timeout=timeout)
    except FutureTimeout:
        logger.info("%s 超过 %.1fs，按无结果处理：%s", label, timeout, target)
        future.cancel()
        return fallback
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def _resolve_a(target: str, timeout: float) -> List[str]:
    """解析目标 A/AAAA 地址，并过滤成合法 IP 字符串。"""
    def _lookup() -> List[str]:
        infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
        ips = sorted({info[4][0] for info in infos if info and info[4]})
        return [ip for ip in ips if _is_ip(ip)]

    try:
        return _call_with_timeout(_lookup, timeout, "A 记录解析", target, [])
    except (socket.gaierror, OSError) as exc:
        logger.info("A 记录解析失败 %s：%s", target, exc.__class__.__name__)
        return []


def _resolve_cname(target: str, timeout: float) -> List[str]:
    """尝试获取 canonical name 和别名。"""
    def _lookup() -> List[str]:
        canonical, aliases, _ = socket.gethostbyname_ex(target)
        names = {canonical, *aliases}
        return sorted(name.rstrip(".") for name in names if name and name.rstrip(".") != target.rstrip("."))

    try:
        return _call_with_timeout(_lookup, timeout, "CNAME 解析", target, [])
    except (socket.gaierror, OSError):
        return []


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_private_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def is_probable_cdn(cnames: List[str], ips: List[str]) -> bool:
    """根据 CNAME 关键词和公网 IP 分布做基础 CDN 判断。"""
    cname_blob = " ".join(cnames).lower()
    if any(keyword in cname_blob for keyword in CDN_CNAME_KEYWORDS):
        return True
    public_ips = [ip for ip in ips if not _is_private_ip(ip)]
    if len(public_ips) >= 3:
        return True
    return any(ip.startswith(CDN_ASN_HINTS) for ip in public_ips)


def dns_lookup(target: str, timeout: float | None = None) -> List[Asset]:
    """执行 DNS 解析并返回 domain/ip 资产。"""
    target = target.strip().rstrip(".")
    request_timeout = timeout if timeout is not None else Settings.from_env().timeout
    started = time.monotonic()
    ips = _resolve_a(target, timeout=request_timeout)
    remaining = max(0.0, request_timeout - (time.monotonic() - started))
    cnames = _resolve_cname(target, timeout=remaining) if remaining > 0.1 else []
    cdn = is_probable_cdn(cnames, ips)
    assets: List[Asset] = [
        Asset(
            asset=target,
            asset_type="domain",
            source="dns",
            raw={},
            tags=["cdn"] if cdn else [],
            confidence=0.75,
            metadata={"a_records": ips, "cname_records": cnames, "probable_cdn": cdn},
        )
    ]
    for ip in ips:
        assets.append(
            Asset(
                asset=ip,
                asset_type="ip",
                source="dns",
                raw={},
                tags=["private-ip"] if _is_private_ip(ip) else [],
                confidence=0.7,
                metadata={"domain": target, "probable_cdn": cdn},
            )
        )
    return assets
