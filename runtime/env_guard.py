"""运行环境 fail-fast 守卫。"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from runtime.environment_cache import load_or_create_environment_cache, refresh_environment_cache


def ensure_environment_ready(refresh: bool = False) -> tuple[dict[str, Any], bool]:
    """读取或刷新环境缓存，并在 fatal error 时立即退出。"""
    if refresh:
        summary = refresh_environment_cache()
        detected = True
    else:
        summary, detected = load_or_create_environment_cache()
    validation = summary.get("validation") or {}
    if validation.get("status") != "ok" or validation.get("fatal_errors"):
        print_environment_summary(summary, detected=detected)
        print("运行环境校验失败，已 fail-fast 中断 workflow。", file=sys.stderr)
        raise SystemExit(1)
    return summary, detected


def print_environment_summary(summary: dict[str, Any], detected: bool = False) -> None:
    """中文打印环境摘要，不输出任何 Secret。"""
    validation = summary.get("validation") or {}
    print("运行环境摘要：")
    print(f"- 来源：{'重新检测' if detected else '环境缓存'}")
    print(f"- created_at：{summary.get('created_at', '')}")
    print(f"- platform：{summary.get('platform', '')}")
    print(f"- platform_release：{summary.get('platform_release', '')}")
    print(f"- python_version：{summary.get('python_version', '')}")
    print(f"- venv：{summary.get('venv')}")
    print(f"- httpx_installed：{summary.get('httpx_installed')}")
    print(f"- httpx_cli_available：{summary.get('httpx_cli_available')}")
    print(f"- cdncheck_cli_available：{summary.get('cdncheck_cli_available')}")
    print(f"- dnsx_cli_available：{summary.get('dnsx_cli_available')}")
    print(f"- output_writable：{summary.get('output_writable')}")
    print(f"- fofa_configured：{summary.get('fofa_configured')}")
    print(f"- quake_configured：{summary.get('quake_configured')}")
    print(f"- zerozone_configured：{summary.get('zerozone_configured')}")
    print(f"- validation.status：{validation.get('status', '')}")
    print(f"- hunter_configured：{summary.get('hunter_configured')}")
    for warning in validation.get("warnings", []):
        print(f"WARNING：{warning}")
    for error in validation.get("fatal_errors", []):
        print(f"ERROR：{error}")


def save_environment_summary_copy(summary: dict[str, Any], path: str | Path) -> Path:
    """把环境摘要复制保存到 workflow 输出目录。"""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return output_path
