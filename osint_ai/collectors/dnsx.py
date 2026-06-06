"""ProjectDiscovery dnsx CLI 封装。

批量 DNS 解析，拿可靠的 A / CNAME 记录。标准库 ``socket.gethostbyname_ex`` 的
CNAME（aliases）在很多系统上拿不到真正的 CNAME 链，直接影响同源簇 cluster 的
「第三方托管」判定；dnsx 与 pdhttpx / cdncheck 同家族，给出可靠 CNAME。

二进制路径由环境变量 ``DNSX_PATH`` 指定，默认 ``dnsx``；缺失或调用失败时
``resolve_dns`` 返回 ``None``，由调用方回退到 socket ``dns_lookup``。代码不调用 LLM。
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from typing import Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)

DEFAULT_DNSX_BIN = "dnsx"


def resolve_dnsx_bin() -> str:
    """返回 dnsx 二进制路径；优先环境变量 DNSX_PATH，默认 dnsx。"""
    return (os.environ.get("DNSX_PATH") or "").strip() or DEFAULT_DNSX_BIN


def dnsx_available(bin_path: Optional[str] = None) -> bool:
    """检测 dnsx 是否可用（PATH 命中或绝对路径存在）。"""
    path = bin_path or resolve_dnsx_bin()
    return bool(shutil.which(path)) or os.path.isfile(path)


def _norm_list(value: object) -> List[str]:
    items = value if isinstance(value, list) else ([value] if value else [])
    out: List[str] = []
    for item in items:
        text = str(item or "").strip().rstrip(".").lower()
        if text and text not in out:
            out.append(text)
    return out


def _parse_record(record: Dict[str, object]) -> Optional[tuple[str, dict]]:
    """解析一条 dnsx jsonl 记录为 (host, {"a", "cname"})；字段名做防御性兼容。"""
    host = record.get("host") or record.get("input") or record.get("name")
    if not host:
        return None
    return str(host).strip().rstrip(".").lower(), {
        "a": _norm_list(record.get("a")),
        "cname": _norm_list(record.get("cname")),
    }


def _proc_timeout(hosts: List[str], timeout: Optional[float]) -> int:
    base = int(timeout) if timeout else 10
    return max(30, base + len(hosts) // 50)


def resolve_dns(hosts: Iterable[str], timeout: Optional[float] = None) -> Optional[Dict[str, dict]]:
    """批量解析 host 的 A / CNAME。

    返回 ``{host: {"a": [...], "cname": [...]}}``；dnsx 缺失或调用失败时返回 ``None``，
    调用方据此回退 socket dns_lookup。dnsx 通常只输出有结果的 host，未出现的 host
    由调用方按空解析处理。
    """
    host_list = sorted({str(item).strip().rstrip(".").lower() for item in hosts if str(item or "").strip()})
    if not host_list:
        return {}

    bin_path = resolve_dnsx_bin()
    if not dnsx_available(bin_path):
        logger.warning("未找到 dnsx CLI（%s），DNS 解析回退 socket", bin_path)
        return None

    command = [bin_path, "-json", "-a", "-cname", "-silent"]
    try:
        proc = subprocess.run(
            command,
            input="\n".join(host_list),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_proc_timeout(host_list, timeout),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("dnsx 调用失败：%s", exc.__class__.__name__)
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
        if parsed is None:
            continue
        host, info = parsed
        if host in result:  # 同 host 多行（不同记录类型）合并
            result[host]["a"] = _norm_list(result[host]["a"] + info["a"])
            result[host]["cname"] = _norm_list(result[host]["cname"] + info["cname"])
        else:
            result[host] = info
    return result
