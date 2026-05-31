"""AI Strategy Bridge。

负责把外部 Skill/Claude Code 生成的 strategy JSON 接入 Python 执行链路：
读取文件、提取 tasks、清理危险字段、调用 schema 校验、保存审计结果。
本模块只处理策略数据，不执行采集，也不读取本地凭证。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from osint_ai.ai.ai_output_validation import validate_query_tasks
from osint_ai.schemas import FORBIDDEN_TASK_FIELDS, validate_tasks


def load_strategy_file(path: str | Path) -> dict[str, Any]:
    """读取 strategy JSON，支持对象格式和任务数组格式。"""
    strategy_path = Path(path)
    try:
        data = json.loads(strategy_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid strategy JSON: {exc.__class__.__name__}") from exc
    except OSError as exc:
        raise ValueError(f"failed to read strategy file: {exc.__class__.__name__}") from exc

    if isinstance(data, list):
        return {"target": None, "tasks": data}
    if isinstance(data, dict):
        return data
    raise ValueError("strategy JSON must be an object or array")


def extract_tasks(strategy: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    """从 strategy 对象或数组中提取任务列表。"""
    if isinstance(strategy, list):
        tasks = strategy
    elif isinstance(strategy, dict):
        tasks = strategy.get("tasks")
    else:
        raise ValueError("strategy must be an object or array")

    if not isinstance(tasks, list):
        raise ValueError("strategy tasks must be a list")
    for index, task in enumerate(tasks):
        if not isinstance(task, dict):
            raise ValueError(f"tasks[{index}] must be an object")
    return tasks


def sanitize_task(task: dict[str, Any]) -> dict[str, Any]:
    """复制并检查单个任务，发现危险字段立即拒绝。"""
    safe_task = _copy_and_check(task)
    if not isinstance(safe_task, dict):
        raise ValueError("task must be an object")
    return safe_task


def sanitize_tasks(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """批量清洗任务。"""
    return [sanitize_task(task) for task in tasks]


def validate_strategy_tasks(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """清洗并调用 schemas.validate_tasks，保证不绕过统一校验。

    在结构校验之上追加 query 字符串的确定性语法校验（引号/括号配对、平台字段名
    白名单、scope 绑定、size 上限），让 AI 漏引号或越界的 query 在入队前必被拦下。
    """
    safe_tasks = sanitize_tasks(tasks)
    errors = validate_tasks(safe_tasks)
    errors.extend(validate_query_tasks(safe_tasks))
    if errors:
        raise ValueError("; ".join(errors))
    return safe_tasks


def load_ai_strategy(path: str | Path) -> list[dict[str, Any]]:
    """读取外部 strategy 文件并返回可入队的安全任务。"""
    strategy = load_strategy_file(path)
    tasks = extract_tasks(strategy)
    return validate_strategy_tasks(tasks)


def _copy_and_check(value: Any) -> Any:
    """递归复制 strategy 片段，同时检查禁止字段。"""
    if isinstance(value, dict):
        safe: dict[str, Any] = {}
        for key, child in value.items():
            key_text = str(key)
            if key_text.lower() in FORBIDDEN_TASK_FIELDS:
                raise ValueError(f"forbidden task field: {key_text}")
            safe[key_text] = _copy_and_check(child)
        return safe
    if isinstance(value, list):
        return [_copy_and_check(item) for item in value]
    return value
