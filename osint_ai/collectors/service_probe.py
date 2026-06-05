"""非 web 端口（邮件等）的轻量服务探测。

pd httpx 只探 web；邮件/FTP 等非 HTTP 端口改用标准库 socket/ssl 做确定性探测：
TCP 连通即视为服务存活，明文端口读 banner 识别协议，TLS 端口（465/993/995）
复用 ``inspect_tls_certificate`` 拿证书 SAN。存活语义独立于 web 的 200/302/401，
不套 HTTP 状态码，代码不调用 LLM。
"""

from __future__ import annotations

import logging
import socket
from typing import Dict, Iterable, List, Optional, Tuple

from osint_ai.collectors.alive_probe import classify_probe_failure, inspect_tls_certificate
from osint_ai.schemas import Asset


logger = logging.getLogger(__name__)

# 端口 → 服务标签（IANA 常见端口，确定性事实）。
PLAINTEXT_SERVICES = {21: "ftp", 25: "smtp", 110: "pop3", 143: "imap", 587: "smtp"}
TLS_SERVICES = {465: "smtp", 993: "imap", 995: "pop3"}
WEB_PORTS = frozenset({80, 443, 8080, 8443, 8000, 8888})
HTTPS_PORTS = frozenset({443, 8443})


def service_label_for_port(port: int) -> Optional[str]:
    return TLS_SERVICES.get(port) or PLAINTEXT_SERVICES.get(port)


def is_web_port(port: int) -> bool:
    """web 端口由 httpx 处理；其余交给本模块。"""
    return port in WEB_PORTS


def _decode_banner(data: bytes) -> str:
    return data.decode("utf-8", "ignore").strip()[:200]


def _label_from_banner(banner: str) -> Optional[str]:
    lowered = banner.lower()
    if lowered.startswith("220") and "ftp" in lowered:
        return "ftp"
    if lowered.startswith("220") and ("smtp" in lowered or "esmtp" in lowered):
        return "smtp"
    if lowered.startswith("+ok"):
        return "pop3"
    if lowered.startswith("* ok"):
        return "imap"
    return None


def _tcp_probe(host: str, port: int, timeout: float) -> Tuple[bool, str, Optional[Dict[str, Optional[str]]]]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                data = sock.recv(256)
            except (OSError, socket.timeout):
                data = b""
        return True, _decode_banner(data), None
    except (OSError, socket.timeout) as exc:
        return False, "", classify_probe_failure(exc)


def service_probe(
    host: str, port: int | str, timeout: float = 5.0
) -> Tuple[Optional[Asset], Optional[Dict[str, Optional[str]]]]:
    """探测单个非 web 服务端口；存活返回 (Asset, None)，否则 (None, 不可达原因)。"""
    host = str(host).strip()
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return None, {"reason": "unreachable", "detail": "无效端口", "tls_error": None}
    if not host:
        return None, {"reason": "unreachable", "detail": "空主机", "tls_error": None}

    label = service_label_for_port(port_int) or "tcp"
    banner = ""
    san: List[str] = []
    tls_error: Optional[str] = None

    if port_int in TLS_SERVICES:
        info = inspect_tls_certificate(f"{host}:{port_int}", timeout=timeout)
        san = [str(name).lower() for name in info.get("san", [])]
        tls_error = info.get("tls_error")
        if tls_error and not san:
            # 直连 TLS 握手失败，退回 TCP 判存活
            alive, banner, failure = _tcp_probe(host, port_int, timeout)
            if not alive:
                return None, failure
    else:
        alive, banner, failure = _tcp_probe(host, port_int, timeout)
        if not alive:
            return None, failure
        label = _label_from_banner(banner) or label

    metadata = {
        "service": label,
        "port": port_int,
        "alive": True,
        "probe_tool": "service_probe",
    }
    if banner:
        metadata["banner"] = banner
    if san:
        metadata["tls_san"] = san
    if tls_error:
        metadata["tls_error"] = tls_error

    asset = Asset(
        asset=f"{host}:{port_int}",
        asset_type="service",
        source="service_probe",
        raw={},
        tags=[label, "服务存活"],
        confidence=0.78,
        metadata=metadata,
    )
    return asset, None


def service_probe_targets(
    targets: Iterable[Tuple[str, int | str]], timeout: float = 5.0
) -> Tuple[List[Asset], Dict[str, Dict[str, Optional[str]]]]:
    """批量探测 (host, port) 列表，返回 (存活资产, 按 host:port 归类的不可达原因)。"""
    assets: List[Asset] = []
    failures: Dict[str, Dict[str, Optional[str]]] = {}
    for host, port in targets:
        key = f"{host}:{port}"
        asset, failure = service_probe(host, port, timeout=timeout)
        if asset is not None:
            assets.append(asset)
        elif failure is not None:
            failures[key] = failure
    return assets, failures
