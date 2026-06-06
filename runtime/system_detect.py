"""系统环境探测。

只检测长期稳定的本地环境信息，不执行网络请求、DNS、ping、第三方 API
或 HTTP 请求。
"""

from __future__ import annotations

import importlib.util
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from osint_ai.collectors.cdncheck import cdncheck_available
from osint_ai.collectors.dnsx import dnsx_available
from osint_ai.collectors.hunter import is_hunter_configured
from runtime.config import OUTPUT_DIR
from runtime.runtime_validate import validate_environment


def detect_environment() -> dict[str, Any]:
    """执行一次完整环境检测，并返回可缓存的 summary。"""
    summary: dict[str, Any] = {
        "created_at": utc_now(),
        "platform": _platform_name(),
        "platform_release": platform.release(),
        "python_version": _python_version(),
        "venv": _is_venv(),
        "httpx_installed": importlib.util.find_spec("httpx") is not None,
        "httpx_cli_available": _httpx_cli_available(),
        "cdncheck_cli_available": cdncheck_available(),
        "dnsx_cli_available": dnsx_available(),
        "output_writable": _path_writable(OUTPUT_DIR),
        "fofa_configured": bool(os.getenv("FOFA_EMAIL") and os.getenv("FOFA_KEY")),
        "quake_configured": bool(os.getenv("QUAKE_TOKEN")),
        "zerozone_configured": bool(os.getenv("ZEROZONE_KEY_ID")),
        "hunter_configured": is_hunter_configured(),
    }
    summary["validation"] = validate_environment(summary)
    return summary


def _httpx_cli_available() -> bool:
    """检测 pd httpx CLI（ProjectDiscovery，区别于 Python httpx 库）。

    路径取环境变量 HTTPX_PD_PATH，默认 pdhttpx；缺失会在环境校验中显著提示。
    """
    import shutil

    bin_path = os.environ.get("HTTPX_PD_PATH") or "pdhttpx"
    return bool(shutil.which(bin_path)) or os.path.isfile(bin_path)


def utc_now() -> str:
    """返回 UTC ISO8601 时间戳。"""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _platform_name() -> str:
    name = platform.system().lower()
    if name in {"windows", "linux", "darwin"}:
        return name
    return name or "unknown"


def _python_version() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"


def _is_venv() -> bool:
    return sys.prefix != sys.base_prefix or bool(os.environ.get("VIRTUAL_ENV"))


def _path_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".runtime_write_test.tmp"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False
