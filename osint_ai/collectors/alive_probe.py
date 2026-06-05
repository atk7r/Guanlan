"""TLS and probe-failure helpers used by service verification.

Web reachability is handled by ``osint_ai.collectors.httpx_probe`` through the
ProjectDiscovery httpx CLI.  This module intentionally keeps only the shared
TLS/error classification utilities that non-web service probing still needs.
"""

from __future__ import annotations

import socket
import ssl
from typing import Dict, Literal, Optional
from urllib.error import URLError
from urllib.parse import urlparse


TLSError = Literal["san_mismatch", "expired", "self_signed", "protocol_error"]


def _normalize_url(target: str) -> str:
    """把裸域名补成 https URL，供 TLS 证书检查解析 host/port。"""
    target = str(target or "").strip()
    if target.startswith(("http://", "https://")):
        return target
    return f"https://{target}"


def _classify_tls_error(exc: BaseException) -> TLSError:
    """Classify TLS verification and protocol failures into stable labels."""
    verify_message = str(getattr(exc, "verify_message", "") or "")
    reason = getattr(exc, "reason", None)
    if reason and reason is not exc:
        verify_message = f"{verify_message} {reason}"
    message = f"{exc.__class__.__name__} {exc} {verify_message}".lower()
    if "hostname" in message or "not valid for" in message or "ip address mismatch" in message:
        return "san_mismatch"
    if "expired" in message or "certificate has expired" in message:
        return "expired"
    if "self-signed" in message or "self signed" in message or "unknown ca" in message:
        return "self_signed"
    if isinstance(exc, ssl.SSLCertVerificationError):
        code = getattr(exc, "verify_code", None)
        if code in {10}:
            return "expired"
        if code in {18, 19, 20, 21}:
            return "self_signed"
        if code in {62}:
            return "san_mismatch"
    return "protocol_error"


def _tls_error_from_exception(exc: BaseException) -> TLSError:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return _classify_tls_error(exc)
    reason = getattr(exc, "reason", None)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return _classify_tls_error(reason)
    return _classify_tls_error(exc)


def _safe_tls_label(exc: BaseException) -> Optional[str]:
    try:
        return _tls_error_from_exception(exc)
    except Exception:  # noqa: BLE001
        return None


def classify_probe_failure(exc: BaseException) -> Dict[str, Optional[str]]:
    """把探测异常归类成稳定的不可达原因码。"""
    reason_obj = getattr(exc, "reason", None)
    name = exc.__class__.__name__.lower()
    message = str(exc).lower()
    detail = f"{exc.__class__.__name__}: {exc}".strip()

    if (
        isinstance(exc, ssl.SSLError)
        or isinstance(reason_obj, ssl.SSLError)
        or "ssl" in name
        or "certificate" in message
    ):
        return {"reason": "tls_error", "detail": detail, "tls_error": _safe_tls_label(exc)}
    if (
        isinstance(exc, TimeoutError)
        or isinstance(reason_obj, (TimeoutError, socket.timeout))
        or "timeout" in name
        or "timed out" in message
    ):
        return {"reason": "timeout", "detail": detail, "tls_error": None}
    if (
        isinstance(exc, ConnectionResetError)
        or isinstance(reason_obj, ConnectionResetError)
        or "reset" in message
        or "remoteprotocol" in name
    ):
        return {"reason": "connection_reset", "detail": detail, "tls_error": None}
    if isinstance(exc, ConnectionRefusedError) or isinstance(reason_obj, ConnectionRefusedError) or "refused" in message:
        return {"reason": "connection_refused", "detail": detail, "tls_error": None}
    if (
        isinstance(reason_obj, socket.gaierror)
        or "getaddrinfo" in message
        or "name or service not known" in message
        or "nodename nor servname" in message
        or "name resolution" in message
        or "no address associated" in message
    ):
        return {"reason": "dns_failure", "detail": detail, "tls_error": None}
    if isinstance(exc, URLError) and reason_obj:
        return classify_probe_failure(reason_obj)
    return {"reason": "unreachable", "detail": detail, "tls_error": None}


def inspect_tls_certificate(target: str, timeout: float = 3.0) -> dict[str, object]:
    """Do a TLS handshake and return certificate SAN plus verification status."""
    parsed = urlparse(_normalize_url(target))
    host = parsed.hostname
    if not host:
        return {"tls_error": "protocol_error", "san": []}
    port = parsed.port or 443
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
        san = [value for key, value in cert.get("subjectAltName", []) if key.lower() == "dns"]
        return {"tls_error": None, "san": san}
    except (ssl.SSLError, OSError) as exc:
        return {"tls_error": _tls_error_from_exception(exc), "san": []}
