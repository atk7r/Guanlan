"""Standalone strategy library helpers."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Iterable

from agents.strategy_agent.schemas import CollectionTask
from agents.strategy_agent.strategy_bridge import validate_strategy_tasks
from agents.strategy_memory_agent.taxonomy import normalize_target_category
from osint_ai.collectors.query_builder import expand_intents, expand_zerozone_org_intents, hunter_intent_collectors


PROJECT_ROOT = Path(__file__).resolve().parents[2]
BASE_DIR = PROJECT_ROOT / "strategies"
# 扁平结构：strategies/ 根目录下每个种类一个模板（generic.json、education.json...）。
BASE_STRATEGY_DIR = BASE_DIR


def load_strategy(path: str | Path) -> dict[str, Any]:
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
    normalized = normalize_target_category(target_type=target_type)
    path = BASE_STRATEGY_DIR / f"{normalized}.json"
    if not path.exists():
        path = BASE_STRATEGY_DIR / "generic.json"
    return load_strategy(path)


def build_tasks_from_template(target: str, target_type: str | None = None) -> list[dict[str, Any]]:
    """按 target_type 读取种类模板并渲染为可执行的 FOFA/Quake 任务。

    采集 workflow 在未显式指定 strategy 时使用：根据 target_type 选 strategies/<种类>.json，
    缺失时回退 generic.json，渲染 {{root_domain}} 后展开 intents。返回空列表表示没有可用模板任务。
    """
    normalized = (target or "").strip().lower().rstrip(".")
    template = load_base_strategy(target_type or "generic")
    rendered = render_strategy_variables(
        template,
        {
            "target_name": normalized,
            "root_domain": normalized,
            "root_domains": [normalized],
            "target_type": target_type or "",
        },
    )
    return list(rendered.get("tasks") or [])


def render_strategy_variables(strategy: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    rendered = _render_value(copy.deepcopy(strategy), _variable_map(context))
    if not isinstance(rendered, dict):
        raise ValueError("rendered strategy must be an object")
    # Expand intent-based tasks (new format) and merge with any explicit tasks
    intents = rendered.pop("intents", None) or []
    zerozone_intents = rendered.pop("zerozone_intents", None) or []
    expanded = expand_intents(intents) if intents else []
    zerozone_expanded = expand_zerozone_org_intents(zerozone_intents) if zerozone_intents else []
    hunter_expanded = expand_intents(intents, collectors=hunter_intent_collectors()) if intents else []
    existing = list(rendered.get("tasks") or [])
    all_tasks = existing + expanded + zerozone_expanded + hunter_expanded
    if all_tasks:
        rendered["tasks"] = validate_strategy_tasks(all_tasks)
    return rendered


def merge_strategies(strategies: Iterable[dict[str, Any]]) -> dict[str, Any]:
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
