"""策略库读写与模板变量渲染。

这里处理 `strategies/` 下的基础策略、生成策略和审查后策略。模块只做
JSON 读写、变量替换、合并和去重，不调用 LLM，也不读取本地凭证。
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Iterable

from osint_ai.ai.strategy_bridge import validate_strategy_tasks
from osint_ai.schemas import CollectionTask


BASE_DIR = Path(__file__).resolve().parents[1] / "strategies"
BASE_STRATEGY_DIR = BASE_DIR / "base"


def load_strategy(path: str | Path) -> dict[str, Any]:
    """读取策略文件，并在包含 tasks 时立即做统一校验。"""
    strategy_path = Path(path)
    try:
        data = json.loads(strategy_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid strategy JSON: {exc.__class__.__name__}") from exc
    except OSError as exc:
        raise ValueError(f"failed to read strategy: {exc.__class__.__name__}") from exc
    if isinstance(data, list):
        return {"target": None, "tasks": data}
    if not isinstance(data, dict):
        raise ValueError("strategy must be an object or task array")
    if "tasks" in data:
        validate_strategy_tasks(data.get("tasks") or [])
    return data


def load_base_strategy(target_type: str) -> dict[str, Any]:
    """按目标类型读取基础策略，不存在时回退到 generic。"""
    normalized = (target_type or "generic").strip().lower()
    path = BASE_STRATEGY_DIR / f"{normalized}.json"
    if not path.exists():
        path = BASE_STRATEGY_DIR / "generic.json"
    return load_strategy(path)


def render_strategy_variables(strategy: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    """把策略中的模板变量替换为目标上下文中的具体值。"""
    rendered = _render_value(copy.deepcopy(strategy), _variable_map(context))
    if not isinstance(rendered, dict):
        raise ValueError("rendered strategy must be an object")
    if "tasks" in rendered:
        rendered["tasks"] = validate_strategy_tasks(rendered.get("tasks") or [])
    return rendered


def merge_strategies(strategies: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """合并多个策略，并对任务进行校验和去重。"""
    merged: dict[str, Any] = {"target": None, "tasks": []}
    for strategy in strategies:
        if not isinstance(strategy, dict):
            raise ValueError("strategy must be an object")
        if strategy.get("target"):
            merged["target"] = strategy["target"]
        merged["tasks"].extend(strategy.get("tasks") or [])
    merged["tasks"] = dedupe_tasks(validate_strategy_tasks(merged["tasks"]))
    return merged


def dedupe_tasks(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """基于 CollectionTask 指纹去除重复任务。"""
    safe_tasks = validate_strategy_tasks(tasks)
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for task in safe_tasks:
        fingerprint = CollectionTask.from_dict(task).fingerprint()
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        unique.append(task)
    return unique


def save_strategy(strategy: dict[str, Any], path: str | Path) -> None:
    """保存策略到 UTF-8 JSON 文件。"""
    tasks = validate_strategy_tasks(strategy.get("tasks") or [])
    payload = {"target": strategy.get("target"), "tasks": tasks}
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _variable_map(context: dict[str, Any]) -> dict[str, str]:
    root_domains = context.get("root_domains") or []
    root_domain = context.get("root_domain") or (root_domains[0] if root_domains else "")
    return {
        "{{target_name}}": str(context.get("target_name") or ""),
        "{{root_domain}}": str(root_domain),
        "{{target_type}}": str(context.get("target_type") or ""),
    }


def _render_value(value: Any, variables: dict[str, str]) -> Any:
    if isinstance(value, str):
        result = value
        for key, replacement in variables.items():
            result = result.replace(key, replacement)
        return result
    if isinstance(value, list):
        return [_render_value(item, variables) for item in value]
    if isinstance(value, dict):
        return {str(key): _render_value(child, variables) for key, child in value.items()}
    return value
