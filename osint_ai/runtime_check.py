"""兼容旧导入路径的运行环境检测包装。

环境检测已经迁移到项目级 `runtime/` 包。这里保留旧函数名，避免外部脚本
导入失败；实际逻辑走 environment cache，不再每次 full detect。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from runtime.env_guard import print_environment_summary, save_environment_summary_copy
from runtime.environment_cache import load_or_create_environment_cache


def run_runtime_check() -> dict[str, Any]:
    """兼容旧调用：读取缓存，缓存不存在时才检测。"""
    summary, _ = load_or_create_environment_cache()
    return summary


def save_runtime_check(result: dict[str, Any], path: str | Path) -> Path:
    """兼容旧调用：保存环境摘要副本。"""
    return save_environment_summary_copy(result, path)


def print_runtime_check(result: dict[str, Any]) -> None:
    """兼容旧调用：中文打印环境摘要。"""
    print_environment_summary(result, detected=False)
