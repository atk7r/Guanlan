"""Standalone strategy bridge.

This module reads, sanitizes, and validates strategy JSON. It never executes
collectors and never reads local credentials.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agents.strategy_agent.schemas import FORBIDDEN_TASK_FIELDS, validate_tasks
from osint_ai.ai.ai_output_validation import validate_query_tasks


def load_strategy_file(path: str | Path) -> dict[str, Any]:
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
    safe_task = _copy_and_check(task)
    if not isinstance(safe_task, dict):
        raise ValueError("task must be an object")
    return safe_task


def sanitize_tasks(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [sanitize_task(task) for task in tasks]


def validate_strategy_tasks(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    safe_tasks = sanitize_tasks(tasks)
    errors = validate_tasks(safe_tasks)
    errors.extend(validate_query_tasks(safe_tasks))
    if errors:
        raise ValueError("; ".join(errors))
    return safe_tasks


def load_ai_strategy(path: str | Path) -> list[dict[str, Any]]:
    strategy = load_strategy_file(path)
    tasks = extract_tasks(strategy)
    return validate_strategy_tasks(tasks)


def _copy_and_check(value: Any) -> Any:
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

