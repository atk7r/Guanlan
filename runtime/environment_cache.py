"""环境检测缓存。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from runtime.config import ENVIRONMENT_CACHE_PATH
from runtime.runtime_validate import validate_environment
from runtime.system_detect import detect_environment


def environment_cache_exists(path: str | Path = ENVIRONMENT_CACHE_PATH) -> bool:
    """判断环境缓存是否存在。"""
    return Path(path).exists()


def load_environment_cache(path: str | Path = ENVIRONMENT_CACHE_PATH) -> dict[str, Any]:
    """读取环境缓存，不执行重新检测。"""
    cache_path = Path(path)
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"环境缓存读取失败：{exc.__class__.__name__}") from exc
    if not isinstance(data, dict):
        raise ValueError("环境缓存格式错误：根节点必须是 JSON object")
    data["validation"] = validate_environment(data)
    return data


def save_environment_cache(summary: dict[str, Any], path: str | Path = ENVIRONMENT_CACHE_PATH) -> Path:
    """保存环境缓存 JSON。"""
    cache_path = Path(path)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return cache_path


def refresh_environment_cache(path: str | Path = ENVIRONMENT_CACHE_PATH) -> dict[str, Any]:
    """强制重新检测环境并覆盖缓存。"""
    summary = detect_environment()
    save_environment_cache(summary, path)
    return summary


def load_or_create_environment_cache(path: str | Path = ENVIRONMENT_CACHE_PATH) -> tuple[dict[str, Any], bool]:
    """缓存存在则读取；不存在才执行完整检测。

    返回 `(summary, detected)`，其中 `detected=True` 表示本次发生了 full detect。
    """
    if environment_cache_exists(path):
        return load_environment_cache(path), False
    return refresh_environment_cache(path), True

