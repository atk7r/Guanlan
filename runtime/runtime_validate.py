"""运行环境缓存校验。"""

from __future__ import annotations

import sys
from typing import Any

from runtime.config import MIN_PYTHON


def validate_environment(summary: dict[str, Any]) -> dict[str, Any]:
    """校验 environment summary，并返回 validation 结构。"""
    fatal_errors: list[str] = []
    warnings: list[str] = []

    if not _python_version_ok(str(summary.get("python_version") or "")):
        fatal_errors.append("Python 版本不满足要求，要求 Python >= 3.10")
    if not bool(summary.get("httpx_installed")):
        fatal_errors.append("未安装 httpx，请在当前 venv 中运行 python -m pip install httpx")
    if not bool(summary.get("httpx_cli_available")):
        fatal_errors.append("pdhttpx 未安装，web 探活不可用，已确认可达资产将全部缺失；请安装 ProjectDiscovery httpx 并配置 HTTPX_PD_PATH 或 PATH")
    if not bool(summary.get("cdncheck_cli_available")):
        warnings.append(
            "cdncheck 未安装，CDN 判断回退确定性手写规则（覆盖面较窄）；建议安装 ProjectDiscovery cdncheck 并配置 CDNCHECK_PATH 或加入 PATH"
        )
    if not bool(summary.get("dnsx_cli_available")):
        warnings.append(
            "dnsx 未安装，DNS 解析回退 socket（CNAME 可能不全，影响同源簇判定）；建议安装 ProjectDiscovery dnsx 并配置 DNSX_PATH 或加入 PATH"
        )
    if not bool(summary.get("output_writable")):
        fatal_errors.append("output/ 目录不可写")
    if not bool(summary.get("venv")):
        warnings.append("当前未检测到虚拟环境，建议先激活 venv")

    return {
        "status": "ok" if not fatal_errors else "failed",
        "fatal_errors": fatal_errors,
        "warnings": warnings,
    }


def _python_version_ok(version: str) -> bool:
    if sys.version_info >= MIN_PYTHON:
        return True
    parts = version.split(".", 2)
    try:
        major = int(parts[0])
        minor = int(parts[1])
    except (IndexError, ValueError):
        return False
    return (major, minor) >= MIN_PYTHON
