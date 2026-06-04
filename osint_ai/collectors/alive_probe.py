"""HTTP/HTTPS 存活探测采集器。

负责访问目标 URL、提取状态码、标题、Server、跳转链、favicon hash 和
基础 TLS 信息。返回统一 Asset 对象，失败时记录日志并让队列继续执行。
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import logging
import re
import socket
import ssl
from typing import Dict, Iterable, List, Optional, Literal
from urllib.parse import urljoin, urlparse
from urllib import request
from urllib.error import HTTPError, URLError

from osint_ai.config import Settings
from osint_ai.rate_limiter import retry_async
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text, decode_bytes


logger = logging.getLogger(__name__)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
TLSError = Literal["san_mismatch", "expired", "self_signed", "protocol_error"]


def _normalize_url(target: str) -> str:
    """把裸域名补成 https URL。"""
    target = target.strip()
    if target.startswith(("http://", "https://")):
        return target
    return f"https://{target}"


def _extract_title(html: str) -> Optional[str]:
    """从 HTML 中提取并清洗 title。"""
    match = TITLE_RE.search(html or "")
    if not match:
        return None
    return clean_text(re.sub(r"\s+", " ", match.group(1)))[:200]


def _declared_charset(content_type: str) -> str | None:
    if "charset=" not in content_type.lower():
        return None
    return content_type.split("charset=", 1)[1].split(";", 1)[0].strip()


class TrackingRedirectHandler(request.HTTPRedirectHandler):
    def __init__(self) -> None:
        self.chain: List[str] = []
        super().__init__()

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        self.chain.append(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_url(url: str, headers: Dict[str, str], timeout: float, verify_tls: bool = True):
    redirect_handler = TrackingRedirectHandler()
    opener = request.build_opener(redirect_handler)
    req = request.Request(url, headers=headers, method="GET")
    context = None if verify_tls else ssl._create_unverified_context()
    try:
        response = opener.open(req, timeout=timeout, context=context)  # type: ignore[call-arg]
    except TypeError:
        https_handler = request.HTTPSHandler(context=context) if context else request.HTTPSHandler()
        opener = request.build_opener(redirect_handler, https_handler)
        response = opener.open(req, timeout=timeout)
    return response, redirect_handler.chain


def classify_tls_error(exc: BaseException) -> TLSError:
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
        return classify_tls_error(exc)
    reason = getattr(exc, "reason", None)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return classify_tls_error(reason)
    return classify_tls_error(exc)


def _safe_tls_label(exc: BaseException) -> Optional[str]:
    try:
        return _tls_error_from_exception(exc)
    except Exception:  # noqa: BLE001
        return None


def classify_probe_failure(exc: BaseException) -> Dict[str, Optional[str]]:
    """把探测异常归类成稳定的不可达原因码。

    返回 {"reason", "detail", "tls_error"}；reason 取值：timeout /
    connection_reset / connection_refused / dns_failure / tls_error / unreachable。
    """
    reason_obj = getattr(exc, "reason", None)
    name = exc.__class__.__name__.lower()
    message = str(exc).lower()
    detail = f"{exc.__class__.__name__}: {exc}".strip()

    if isinstance(exc, ssl.SSLError) or isinstance(reason_obj, ssl.SSLError) or "ssl" in name or "certificate" in message:
        return {"reason": "tls_error", "detail": detail, "tls_error": _safe_tls_label(exc)}
    if (
        isinstance(exc, TimeoutError)
        or isinstance(reason_obj, (TimeoutError, socket.timeout))
        or "timeout" in name
        or "timed out" in message
    ):
        return {"reason": "timeout", "detail": detail, "tls_error": None}
    if isinstance(exc, ConnectionResetError) or isinstance(reason_obj, ConnectionResetError) or "reset" in message or "remoteprotocol" in name:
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


def _favicon_hash(final_url: str, headers: Dict[str, str], timeout: float) -> Optional[str]:
    try:
        favicon_url = urljoin(final_url, "/favicon.ico")
        response, _ = _open_url(favicon_url, headers, timeout)
        content = response.read(1024 * 1024)
        if response.status >= 400 or not content:
            return None
        return hashlib.md5(content).hexdigest()
    except (HTTPError, URLError, TimeoutError, ssl.SSLError):
        return None


def probe_target(target: str, settings: Settings | None = None) -> Optional[Asset]:
    """同步探测单个目标，成功时返回 URL Asset。"""
    asset, _ = probe_target_with_failure(target, settings=settings)
    return asset


def probe_target_with_failure(
    target: str, settings: Settings | None = None
) -> tuple[Optional[Asset], Optional[Dict[str, Optional[str]]]]:
    """同步探测单个目标；成功返回 (Asset, None)，失败返回 (None, 不可达原因)。"""
    settings = settings or Settings.from_env()
    url = _normalize_url(target)
    headers = {"User-Agent": settings.user_agent}
    try:
        response, redirects = _open_url(url, headers, settings.timeout, verify_tls=True)
        tls_error: TLSError | None = None
    except HTTPError as exc:
        tls_error = None
        response = exc
        redirects = []
    except ssl.SSLError as exc:
        tls_error = _tls_error_from_exception(exc)
        try:
            response, redirects = _open_url(url, headers, settings.timeout, verify_tls=False)
        except (HTTPError, URLError, TimeoutError, ssl.SSLError, http.client.HTTPException, ConnectionError) as fallback_exc:
            logger.info("存活探测失败 %s：%s", target, fallback_exc.__class__.__name__)
            return None, classify_probe_failure(fallback_exc)
    except (URLError, TimeoutError) as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, ssl.SSLError):
            tls_error = _tls_error_from_exception(exc)
            try:
                response, redirects = _open_url(url, headers, settings.timeout, verify_tls=False)
            except (HTTPError, URLError, TimeoutError, ssl.SSLError, http.client.HTTPException, ConnectionError) as fallback_exc:
                logger.info("存活探测失败 %s：%s", target, fallback_exc.__class__.__name__)
                return None, classify_probe_failure(fallback_exc)
        elif url.startswith("https://"):
            tls_error = None
            try:
                response, redirects = _open_url("http://" + urlparse(url).netloc, headers, settings.timeout)
            except (HTTPError, URLError, TimeoutError, ssl.SSLError):
                logger.info("存活探测失败 %s：%s", target, exc.__class__.__name__)
                return None, classify_probe_failure(exc)
        else:
            logger.info("存活探测失败 %s：%s", target, exc.__class__.__name__)
            return None, classify_probe_failure(exc)
    except (http.client.HTTPException, ConnectionError) as exc:
        logger.info("存活探测失败 %s：%s", target, exc.__class__.__name__)
        return None, classify_probe_failure(exc)

    body = response.read(1024 * 1024)
    content_type = response.headers.get("content-type", "")
    text = decode_bytes(body, _declared_charset(content_type))
    title = _extract_title(text) if "html" in content_type.lower() else None
    final_url = response.geturl()
    redirect_chain = [url] + redirects + ([final_url] if not redirects or redirects[-1] != final_url else [])
    fav_hash = _favicon_hash(final_url, headers, settings.timeout) if settings.enable_favicon else None
    tls_info: Dict[str, object] = {"https": final_url.startswith("https://")}
    status_code = getattr(response, "status", None) or response.getcode()

    asset = Asset(
        asset=final_url,
        asset_type="url",
        source="alive_probe",
        raw={},
        tls_error=tls_error,
        confidence=0.9 if 200 <= int(status_code) < 400 else 0.65,
        metadata={
            "probe_origin": target,
            "status_code": status_code,
            "title": title,
            "server": clean_text(response.headers.get("server")),
            "final_url": final_url,
            "redirect_chain": redirect_chain,
            "favicon_hash": fav_hash,
            "content_type": content_type,
            "content_length": len(body),
            "tls": tls_info,
            "tls_error": tls_error,
        },
    )
    return asset, None


def alive_probe(targets: Iterable[str], settings: Settings | None = None) -> List[Asset]:
    """同步探测多个目标。"""
    assets, _ = alive_probe_with_failures(targets, settings=settings)
    return assets


def alive_probe_with_failures(
    targets: Iterable[str], settings: Settings | None = None
) -> tuple[List[Asset], Dict[str, Dict[str, Optional[str]]]]:
    """同步探测多个目标，同时返回成功资产和按目标归类的不可达原因。"""
    assets: List[Asset] = []
    failures: Dict[str, Dict[str, Optional[str]]] = {}
    for target in targets:
        asset, failure = probe_target_with_failure(target, settings=settings)
        if asset:
            assets.append(asset)
        elif failure:
            failures[target] = failure
    return assets, failures


async def _async_favicon_hash(client, final_url: str) -> Optional[str]:  # type: ignore[no-untyped-def]
    try:
        response = await client.get(urljoin(final_url, "/favicon.ico"))
        if response.status_code >= 400 or not response.content:
            return None
        return hashlib.md5(response.content).hexdigest()
    except Exception:
        return None


async def async_probe_target(
    target: str,
    settings: Settings | None = None,
    timeout: float | None = None,
    retry: int | None = None,
    backoff: float | None = None,
) -> Optional[Asset]:
    """异步探测单个目标；失败时返回 None，不中断其他任务。"""
    asset, _ = await async_probe_target_with_failure(
        target, settings=settings, timeout=timeout, retry=retry, backoff=backoff
    )
    return asset


async def async_probe_target_with_failure(
    target: str,
    settings: Settings | None = None,
    timeout: float | None = None,
    retry: int | None = None,
    backoff: float | None = None,
) -> tuple[Optional[Asset], Optional[Dict[str, Optional[str]]]]:
    """异步探测单个目标；成功返回 (Asset, None)，失败返回 (None, 不可达原因)。"""
    settings = settings or Settings.from_env()
    try:
        import httpx
    except ImportError:
        logger.warning("未安装 httpx，已跳过异步存活探测")
        return None, {"reason": "unreachable", "detail": "httpx 未安装，跳过异步探测", "tls_error": None}

    url = _normalize_url(target)
    request_timeout = timeout or settings.timeout
    headers = {"User-Agent": settings.user_agent}

    async def _request(verify: bool = True):
        async with httpx.AsyncClient(
            timeout=request_timeout,
            headers=headers,
            follow_redirects=True,
            verify=verify,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        ) as client:
            response = await client.get(url)
            favicon = await _async_favicon_hash(client, str(response.url)) if settings.enable_favicon else None
            return response, favicon

    async def _with_fallback():
        try:
            response, favicon = await _request(verify=True)
            return response, favicon, None
        except Exception as exc:
            tls_error = _tls_error_from_exception(exc)
            if url.startswith("https://"):
                try:
                    response, favicon = await _request(verify=False)
                    return response, favicon, tls_error
                except Exception:
                    async with httpx.AsyncClient(timeout=request_timeout, headers=headers, follow_redirects=True) as client:
                        response = await client.get("http://" + urlparse(url).netloc)
                        favicon = await _async_favicon_hash(client, str(response.url)) if settings.enable_favicon else None
                        return response, favicon, tls_error
            raise

    try:
        response, fav_hash, tls_error = await retry_async(
            _with_fallback,
            retry if retry is not None else settings.default_retries,
            backoff if backoff is not None else settings.default_backoff,
        )
    except Exception as exc:  # noqa: BLE001
        logger.info("存活探测失败 %s：%s", target, exc.__class__.__name__)
        return None, classify_probe_failure(exc)

    content_type = response.headers.get("content-type", "")
    body_text = clean_text(response.text)
    title = _extract_title(body_text) if "html" in content_type.lower() else None
    final_url = str(response.url)
    redirect_chain = [str(item.url) for item in response.history] + [final_url]
    asset = Asset(
        asset=final_url,
        asset_type="url",
        source="alive_probe",
        raw={},
        tls_error=tls_error,
        confidence=0.9 if 200 <= int(response.status_code) < 400 else 0.65,
        metadata={
            "probe_origin": target,
            "status_code": response.status_code,
            "title": title,
            "server": clean_text(response.headers.get("server")),
            "final_url": final_url,
            "redirect_chain": redirect_chain,
            "favicon_hash": fav_hash,
            "content_type": content_type,
            "content_length": len(response.content),
            "tls": {"https": final_url.startswith("https://")},
            "tls_error": tls_error,
        },
    )
    return asset, None


async def async_alive_probe(
    targets: Iterable[str],
    settings: Settings | None = None,
    timeout: float | None = None,
    retry: int | None = None,
    backoff: float | None = None,
) -> List[Asset]:
    """异步探测多个目标，并收集成功返回的资产。"""
    assets, _ = await async_alive_probe_with_failures(
        targets, settings=settings, timeout=timeout, retry=retry, backoff=backoff
    )
    return assets


async def async_alive_probe_with_failures(
    targets: Iterable[str],
    settings: Settings | None = None,
    timeout: float | None = None,
    retry: int | None = None,
    backoff: float | None = None,
) -> tuple[List[Asset], Dict[str, Dict[str, Optional[str]]]]:
    """异步探测多个目标，返回成功资产和按目标归类的不可达原因。"""
    settings = settings or Settings.from_env()
    semaphore = asyncio.Semaphore(settings.concurrency_limits.get("alive_probe", settings.probe_workers))

    async def _run(target: str) -> tuple[str, Optional[Asset], Optional[Dict[str, Optional[str]]]]:
        async with semaphore:
            asset, failure = await async_probe_target_with_failure(
                target, settings=settings, timeout=timeout, retry=retry, backoff=backoff
            )
            return target, asset, failure

    results = await asyncio.gather(*[_run(target) for target in targets], return_exceptions=True)
    assets: List[Asset] = []
    failures: Dict[str, Dict[str, Optional[str]]] = {}
    for result in results:
        if isinstance(result, BaseException) or not isinstance(result, tuple):
            continue
        target, asset, failure = result
        if isinstance(asset, Asset):
            assets.append(asset)
        elif failure:
            failures[target] = failure
    return assets, failures
