"""Dev mode query benchmark."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


API_COLLECTORS = {"fofa", "quake", "zerozone", "hunter"}


def select_dev_queries(tasks: list[dict[str, Any]], max_execute_tasks: int = 6) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """仅选择 priority=high 的 FOFA/Quake/zerozone 小样本任务。"""
    selected: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    counts: defaultdict[str, int] = defaultdict(int)
    for task in tasks:
        collector = str(task.get("collector") or "").lower()
        if collector not in API_COLLECTORS:
            skipped.append({"collector": collector, "reason": "dev mode 仅执行 FOFA / Quake / zerozone query benchmark"})
            continue
        if task.get("priority", "medium") != "high":
            skipped.append({"collector": collector, "query": task.get("query"), "reason": "非 high priority，dev mode 跳过"})
            continue
        if counts[collector] >= 3:
            skipped.append({"collector": collector, "query": task.get("query"), "reason": "单 collector 最多执行 3 条 query"})
            continue
        if len(selected) >= max_execute_tasks:
            skipped.append({"collector": collector, "query": task.get("query"), "reason": f"dev mode max_execute_tasks={max_execute_tasks}"})
            continue
        limited = dict(task)
        limited["size"] = min(int(limited.get("size", 10) or 10), 10)
        selected.append(limited)
        counts[collector] += 1
    return selected, skipped


def benchmark_summary(tasks: list[dict[str, Any]], skipped: list[dict[str, Any]]) -> dict[str, Any]:
    """生成 query benchmark 摘要，不包含 Secret。"""
    return {
        "selected_count": len(tasks),
        "skipped_count": len(skipped),
        "queries": [
            {
                "collector": task.get("collector"),
                "query": task.get("query"),
                "size": task.get("size"),
                "priority": task.get("priority"),
            }
            for task in tasks
        ],
        "skipped": skipped,
    }
