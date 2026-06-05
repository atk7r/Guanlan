"""ProjectDiscovery httpx CLI 封装。

通过子进程调用 pd httpx（Go 工具，区别于 Python ``httpx`` 库）做批量存活探测，
一次拿到状态码、标题、Server、favicon、TLS SAN 以及 CDN/WAF/Cloud 判定
（``-cdn`` 内置 cdncheck）。解析 jsonl 输出映射为 ``alive_probe`` 来源的 Asset，
代码本身不调用 LLM，只做子进程编排与结构化解析。

二进制路径由环境变量 ``HTTPX_PD_PATH`` 指定，默认 ``pdhttpx``——刻意不用 ``httpx``，
避免与 Python ``httpx`` 库自带的 ``httpx`` CLI 重名冲突。
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from typing import Dict, Iterable, List, Optional, Tuple

from osint_ai.config import Settings
from osint_ai.schemas import Asset
from osint_ai.text_utils import clean_text


logger = logging.getLogger(__name__)

DEFAULT_HTTPX_BIN = "pdhttpx"


def resolve_httpx_bin() -> str:
    """返回 pd httpx 二进制路径；优先环境变量 HTTPX_PD_PATH，默认 pdhttpx。"""
    return (os.environ.get("HTTPX_PD_PATH") or "").strip() or DEFAULT_HTTPX_BIN


def httpx_available(bin_path: Optional[str] = None) -> bool:
    """检测 pd httpx 是否可用（PATH 命中或绝对路径存在）。"""
    path = bin_path or resolve_httpx_bin()
    return bool(shutil.which(path)) or os.path.isfile(path)


def _build_command(
    bin_path: str,
    settings: Settings,
    timeout: float,
    host_override: Optional[str] = None,
) -> List[str]:
    command = [
        bin_path,
        "-json",
        "-silent",
        "-no-color",
        "-cdn",
        "-tls-grab",
        "-favicon",
        "-timeout",
        str(max(1, int(timeout))),
        "-threads",
        str(max(1, int(settings.probe_workers))),
        "-H",
        f"User-Agent: {settings.user_agent}",
    ]
    if host_override:
        # host-bound 探测：强制 Host 头与 SNI，用于对候选真实 IP 验证 CDN 源站。
        command += ["-H", f"Host: {host_override}", "-sni", host_override]
    return command


def _compact(data: Dict[str, object]) -> Dict[str, object]:
    return {key: value for key, value in data.items() if value not in (None, "", [], {})}


def _extract_san(tls: Dict[str, object]) -> List[str]:
    for key in ("subject_an", "subject_alt_names", "san"):
        value = tls.get(key)
        if isinstance(value, list):
            return [str(item).lower() for item in value if item]
    return []


def _unreachable(detail: str) -> Dict[str, Optional[str]]:
    return {"reason": "unreachable", "detail": detail, "tls_error": None}


def _map_record(record: Dict[str, object]) -> Optional[Asset]:
    """把一条 pd httpx jsonl 记录映射为 alive_probe 来源的 Asset。"""
    if record.get("failed") is True:
        return None
    url = record.get("url") or record.get("input")
    if not url:
        return None
    status = record.get("status_code")
    try:
        status_int = int(status) if status not in (None, "") else None
    except (TypeError, ValueError):
        status_int = None
    tls = record.get("tls") if isinstance(record.get("tls"), dict) else {}
    metadata = _compact(
        {
            "probe_origin": record.get("input") or url,
            "status_code": status_int,
            "title": clean_text(record.get("title")),
            "server": clean_text(record.get("webserver")),
            "final_url": url,
            "favicon_hash": record.get("favicon"),
            "content_type": record.get("content_type"),
            "port": record.get("port"),
            "tech": record.get("tech"),
            "tls": _compact({"https": str(url).startswith("https://"), "san": _extract_san(tls)}),
            "cdn_type": record.get("cdn_type"),
            "cdn_name": record.get("cdn_name"),
            "probe_tool": "pd-httpx",
        }
    )
    confidence = 0.9 if status_int is not None and 200 <= status_int < 400 else 0.65
    return Asset(
        asset=str(url),
        asset_type="url",
        source="alive_probe",
        raw={},
        confidence=confidence,
        metadata=metadata,
    )


def _proc_timeout(targets: List[str], settings: Settings, per_timeout: float) -> int:
    threads = max(1, int(settings.probe_workers))
    waves = max(1, (len(targets) + threads - 1) // threads)
    run_budget = int(per_timeout) * waves + 60
    small_batch_floor = min(120, 30 + int(per_timeout) * waves)
    return max(small_batch_floor, run_budget)


def _run_httpx(
    target_list: List[str],
    settings: Settings,
    per_timeout: float,
    bin_path: str,
    host_override: Optional[str] = None,
) -> Tuple[List[Asset], Dict[str, Dict[str, Optional[str]]]]:
    """实际调用 pd httpx 子进程并解析 jsonl；host_override 用于 host-bound 探测。"""
    command = _build_command(bin_path, settings, per_timeout, host_override)
    try:
        proc = subprocess.run(
            command,
            input="\n".join(target_list),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_proc_timeout(target_list, settings, per_timeout),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("pd httpx 调用失败：%s", exc.__class__.__name__)
        return [], {target: _unreachable(f"pd httpx 调用失败：{exc.__class__.__name__}") for target in target_list}

    assets: List[Asset] = []
    seen: set[str] = set()
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue
        origin = str(record.get("input") or record.get("url") or "")
        asset = _map_record(record)
        if asset is None:
            continue
        if host_override:
            asset.metadata = dict(asset.metadata or {})
            asset.metadata["forced_host"] = host_override
        assets.append(asset)
        if origin:
            seen.add(origin)

    failures = {target: _unreachable("pd httpx 未返回有效响应") for target in target_list if target not in seen}
    return assets, failures


def httpx_probe(
    targets: Iterable[str],
    settings: Settings | None = None,
    timeout: float | None = None,
) -> Tuple[List[Asset], Dict[str, Dict[str, Optional[str]]]]:
    """批量探测目标，返回 (成功资产, 按目标归类的不可达原因)。

    pd httpx 缺失或调用失败时降级：返回空资产 + 全部目标标记 unreachable，不抛异常。
    """
    settings = settings or Settings.from_env()
    target_list = [str(item).strip() for item in targets if str(item or "").strip()]
    if not target_list:
        return [], {}

    bin_path = resolve_httpx_bin()
    if not httpx_available(bin_path):
        logger.warning("未找到 pd httpx CLI（%s），已跳过 httpx 存活探测", bin_path)
        return [], {target: _unreachable("pd httpx 未安装") for target in target_list}

    per_timeout = timeout or settings.timeout
    return _run_httpx(target_list, settings, per_timeout, bin_path)


def httpx_probe_hostbound(
    targets: Iterable[str],
    host: str,
    settings: Settings | None = None,
    timeout: float | None = None,
) -> Tuple[List[Asset], Dict[str, Dict[str, Optional[str]]]]:
    """对候选 IP 做 host-bound 探测（强制 Host 头 + SNI）。

    用于 CDN 源站验证：把同一域名 host 绑定到多个候选 IP 上发起请求，返回的资产
    带 metadata.forced_host。pd httpx 缺失或调用失败时降级返回空资产 + 不可达原因。
    """
    settings = settings or Settings.from_env()
    host = str(host or "").strip()
    target_list = [str(item).strip() for item in targets if str(item or "").strip()]
    if not target_list or not host:
        return [], {}

    bin_path = resolve_httpx_bin()
    if not httpx_available(bin_path):
        logger.warning("未找到 pd httpx CLI（%s），已跳过 host-bound 探测", bin_path)
        return [], {target: _unreachable("pd httpx 未安装") for target in target_list}

    per_timeout = timeout or settings.timeout
    return _run_httpx(target_list, settings, per_timeout, bin_path, host_override=host)
