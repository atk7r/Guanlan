"""Apply memory hints to strategy objects.

Hints can only adjust weight, add scoped FOFA/Quake queries, or attach
cautions. They never delete baseline tasks and never mark assets as facts.
"""

from __future__ import annotations

from typing import Any

from agents.strategy_agent.schemas import CollectionTask, StrategyHint
from agents.strategy_agent.strategy_bridge import validate_strategy_tasks


MAX_SIZE = 100
MIN_DOWNWEIGHT_SIZE = 20


def apply_memory_hints(strategy: dict[str, Any], hints: list[dict[str, Any]]) -> dict[str, Any]:
    """Return a new strategy object with memory hints applied."""
    target = str(strategy.get("target") or "").strip().lower().rstrip(".")
    tasks = validate_strategy_tasks([dict(task) for task in strategy.get("tasks") or []])
    parsed_hints = [StrategyHint.from_dict(hint) for hint in hints]
    cautions: list[str] = list(strategy.get("memory_cautions") or [])
    actions: list[dict[str, Any]] = []
    for hint in parsed_hints:
        if hint.type == "supplement":
            task = _task_from_supplement(target, hint)
            if task and not _has_duplicate_task(tasks, task):
                tasks.append(task)
                actions.append(_action("supplement", hint, task))
            continue
        if hint.type == "caution":
            matched_tasks = _matching_tasks(tasks, hint)
            for task in matched_tasks:
                _annotate_task(task, hint, "caution")
                actions.append(_action("caution", hint, task))
            if hint.reason:
                cautions.append(hint.reason)
                if not matched_tasks:
                    actions.append(_action("caution", hint, None))
            continue
        matched = False
        for task in _matching_tasks(tasks, hint):
            matched = True
            if hint.type == "boost":
                _boost_task(task, hint)
                actions.append(_action("boost", hint, task))
            elif hint.type == "downweight":
                _downweight_task(task, hint)
                actions.append(_action("downweight", hint, task))
        if not matched and hint.reason:
            cautions.append(f"未匹配到可应用任务：{hint.reason}")
            actions.append(_action("unmatched", hint, None))
    safe_tasks = validate_strategy_tasks(tasks)
    result: dict[str, Any] = {"target": target or strategy.get("target"), "tasks": safe_tasks}
    if cautions:
        result["memory_cautions"] = _dedupe_text(cautions)
    if actions:
        result["memory_actions"] = actions
    return result


def _task_from_supplement(target: str, hint: StrategyHint) -> dict[str, Any] | None:
    if not hint.collector:
        return None
    query = _resolve_hint_query(target, hint)
    if not query:
        return None
    task = {
        "collector": hint.collector,
        "query": query,
        "size": _boost_size(hint.weight),
        "priority": "high" if hint.weight >= 0.65 else "medium",
        "memory_weight": hint.weight,
        "memory_reason": hint.reason,
        "memory_action": "supplement",
    }
    validate_strategy_tasks([task])
    return task


def _resolve_hint_query(target: str, hint: StrategyHint) -> str:
    if hint.query:
        return hint.query.strip()
    if hint.query_template:
        return hint.query_template.format(target=target).strip()
    return ""


def _has_duplicate_task(tasks: list[dict[str, Any]], task: dict[str, Any]) -> bool:
    fingerprint = CollectionTask.from_dict(task).fingerprint()
    return any(CollectionTask.from_dict(existing).fingerprint() == fingerprint for existing in tasks)


def _hint_matches_task(task: dict[str, Any], hint: StrategyHint) -> bool:
    if hint.collector and task.get("collector") != hint.collector:
        return False
    if task.get("collector") not in {"fofa", "quake"}:
        return False
    if not hint.pattern or hint.pattern == "general_domain_scope":
        return True
    haystack = " ".join(
        [
            str(task.get("query") or ""),
            str(task.get("purpose") or ""),
            str(task.get("memory_reason") or ""),
        ]
    ).lower()
    return hint.pattern.lower() in haystack


def _matching_tasks(tasks: list[dict[str, Any]], hint: StrategyHint) -> list[dict[str, Any]]:
    return [task for task in tasks if _hint_matches_task(task, hint)]


def _boost_task(task: dict[str, Any], hint: StrategyHint) -> None:
    task["priority"] = "high" if hint.weight >= 0.65 else task.get("priority", "medium")
    task["size"] = max(int(task.get("size", MAX_SIZE)), _boost_size(hint.weight))
    _annotate_task(task, hint, "boost")


def _downweight_task(task: dict[str, Any], hint: StrategyHint) -> None:
    task["priority"] = "low" if hint.weight >= 0.70 else "medium"
    current_size = int(task.get("size", MAX_SIZE))
    task["size"] = max(MIN_DOWNWEIGHT_SIZE, min(current_size, round(MAX_SIZE * (1.0 - min(hint.weight, 0.8)))))
    _annotate_task(task, hint, "downweight")


def _annotate_task(task: dict[str, Any], hint: StrategyHint, action: str) -> None:
    task["memory_weight"] = max(float(task.get("memory_weight") or 0.0), hint.weight)
    if hint.reason:
        task["memory_reason"] = hint.reason
    actions = list(task.get("memory_actions") or [])
    actions.append(action)
    task["memory_actions"] = _dedupe_text(actions)


def _boost_size(weight: float) -> int:
    return max(1, min(MAX_SIZE, round(MAX_SIZE * max(0.3, weight))))


def _action(action: str, hint: StrategyHint, task: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "action": action,
        "hint_type": hint.type,
        "collector": hint.collector,
        "pattern": hint.pattern,
        "weight": hint.weight,
        "reason": hint.reason,
        "task": {"collector": task.get("collector"), "query": task.get("query")} if task else None,
    }


def _dedupe_text(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        text = str(item).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result
