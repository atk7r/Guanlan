"""ProjectDiscovery cdncheck CLI 封装。

对 IP 批量判断是否属于已知 CDN / WAF / Cloud 网段。cdncheck 是 pd httpx ``-cdn``
背后同一套库的独立 CLI；这里用独立二进制在探活前对所有资产统一判 CDN，替代
``dns.is_probable_cdn`` 的手写关键词/前缀表，与 httpx ``-cdn`` 同源、口径一致。

二进制路径由环境变量 ``CDNCHECK_PATH`` 指定，默认 ``cdncheck``；缺失或调用失败时
安静降级（``classify_cdn`` 返回 ``None``），由调用方回退到 ``dns.is_probable_cdn``。
代码本身不调用 LLM，只做子进程编排与结构化解析。
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from typing import Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)

DEFAULT_CDNCHECK_BIN = "cdncheck"


def resolve_cdncheck_bin() -> str:
    """返回 cdncheck 二进制路径；优先环境变量 CDNCHECK_PATH，默认 cdncheck。"""
    return (os.environ.get("CDNCHECK_PATH") or "").strip() or DEFAULT_CDNCHECK_BIN


def cdncheck_available(bin_path: Optional[str] = None) -> bool:
    """检测 cdncheck 是否可用（PATH 命中或绝对路径存在）。"""
    path = bin_path or resolve_cdncheck_bin()
    return bool(shutil.which(path)) or os.path.isfile(path)


def _as_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"true", "yes", "1"}


def _parse_record(record: Dict[str, object]) -> Optional[tuple[str, dict]]:
    """把一条 cdncheck jsonl 记录解析为 (ip, {cdn, waf, cloud, provider})。

    cdncheck 各版本字段名略有差异，做防御性解析：ip 取 input/ip/host；
    provider 取 cdn_name/waf_name/cloud_name/provider 任一非空。
    """
    ip = record.get("input") or record.get("ip") or record.get("host")
    if not ip:
        return None
    provider = (
        record.get("cdn_name")
        or record.get("waf_name")
        or record.get("cloud_name")
        or record.get("provider")
        or ""
    )
    info = {
        "cdn": _as_bool(record.get("cdn")),
        "waf": _as_bool(record.get("waf")),
        "cloud": _as_bool(record.get("cloud")),
        "provider": str(provider),
    }
    # edge = 任一边缘（cdn/waf/cloud）。cdncheck 把 cloudflare 归 waf、google 归 cdn，
    # real_ip 判「是否非真实源站 IP」时三者都算边缘，故统一聚合到 edge 供调用方消费。
    info["edge"] = info["cdn"] or info["waf"] or info["cloud"]
    return str(ip), info


def _proc_timeout(ip_list: List[str], timeout: Optional[float]) -> int:
    base = int(timeout) if timeout else 10
    return max(30, base + len(ip_list) // 50)


def classify_cdn(ips: Iterable[str], timeout: Optional[float] = None) -> Optional[Dict[str, dict]]:
    """批量判断 IP 是否 CDN/WAF/Cloud。

    返回 ``{ip: {"cdn", "waf", "cloud", "provider"}}``；cdncheck 缺失或调用失败时
    返回 ``None``（与「跑了但无命中」的空 dict 区分，便于调用方决定是否回退手写规则）。
    cdncheck 通常只输出命中的 IP，未出现的 IP 视为非 CDN。
    """
    ip_list = sorted({str(item).strip() for item in ips if str(item or "").strip()})
    if not ip_list:
        return {}

    bin_path = resolve_cdncheck_bin()
    if not cdncheck_available(bin_path):
        logger.warning("未找到 cdncheck CLI（%s），CDN 判断回退手写规则", bin_path)
        return None

    command = [bin_path, "-jsonl", "-silent"]
    try:
        proc = subprocess.run(
            command,
            input="\n".join(ip_list),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_proc_timeout(ip_list, timeout),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("cdncheck 调用失败：%s", exc.__class__.__name__)
        return None

    result: Dict[str, dict] = {}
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
        parsed = _parse_record(record)
        if parsed is not None:
            result[parsed[0]] = parsed[1]
    return result
