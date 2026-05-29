"""内置规则策略生成器。

真实 AI 推理发生在项目外部；这里仅提供一个无外部依赖的兜底规则生成器，
让没有传入 strategy 文件时也能构造基础采集任务。
"""

from __future__ import annotations

from typing import Dict, List

from osint_ai.schemas import validate_tasks


def generate_tasks(target: str, size: int = 100) -> List[Dict[str, object]]:
    """Generate collection tasks with deterministic rules.

    This module is intentionally secret-blind. It does not read environment
    variables and only emits task JSON that collectors may execute later.
    """
    target = target.strip().lower().rstrip(".")
    tasks: List[Dict[str, object]] = [
        {"collector": "dns", "target": target, "priority": "high"},
        {"collector": "real_ip", "target": target, "priority": "medium"},
        {"collector": "quake", "query": f'domain:"{target}"', "size": size, "priority": "high"},
        {"collector": "fofa", "query": f'domain="{target}"', "size": size, "priority": "high"},
        {"collector": "alive_probe", "targets": [f"https://{target}", f"http://{target}"], "priority": "medium"},
    ]
    errors = validate_tasks(tasks)
    if errors:
        raise ValueError("; ".join(errors))
    return tasks


def generate_strategy(target: str, size: int = 100) -> Dict[str, object]:
    """返回包含 target 和 tasks 的完整 strategy 对象。"""
    return {"target": target.strip().lower().rstrip("."), "tasks": generate_tasks(target, size=size)}


def validate_strategy(tasks: List[Dict[str, object]]) -> List[str]:
    """兼容旧调用的策略校验入口。"""
    return validate_tasks(tasks)
