"""Standalone deterministic strategy generator.

The strategy agent only generates mapping-platform query tasks. DNS, real_ip
and alive_probe are performed by collect-agent after mapping-platform assets
are returned.
"""

from __future__ import annotations

from typing import Dict, List

from agents.strategy_agent.schemas import validate_tasks
from osint_ai.collectors.query_builder import build_zerozone_org_tasks, expand_intent, hunter_intent_collectors


def generate_tasks(target: str, size: int = 100) -> List[Dict[str, object]]:
    """Generate baseline mapping-platform query tasks with deterministic rules."""
    target = target.strip().lower().rstrip(".")
    intent = {
        "filters": {"domain": target},
        "size": size,
        "priority": "high",
    }
    tasks: List[Dict[str, object]] = expand_intent(intent)
    tasks.extend(build_zerozone_org_tasks(root_domain=target, size=size))
    tasks.extend(expand_intent(intent, collectors=hunter_intent_collectors()))
    errors = validate_tasks(tasks)
    if errors:
        raise ValueError("; ".join(errors))
    return tasks


def generate_strategy(target: str, size: int = 100) -> Dict[str, object]:
    """Return a complete strategy object containing target and tasks."""
    normalized = target.strip().lower().rstrip(".")
    tasks = generate_tasks(normalized, size=size)
    return {"target": normalized, "query_intents": _query_intents_from_tasks(normalized, tasks), "tasks": tasks}


def validate_strategy(tasks: List[Dict[str, object]]) -> List[str]:
    """Compatibility validation entrypoint."""
    return validate_tasks(tasks)


def _query_intents_from_tasks(target: str, tasks: List[Dict[str, object]]) -> List[Dict[str, object]]:
    return [
        {
            "intent": "domain_discovery",
            "scope": {"domain": target},
            "signals": [{"field": "domain", "value": target}],
            "purpose": "发现目标主域相关测绘资产候选",
            "priority": task.get("priority", "high"),
            "score": {
                "target_relevance": 0.9,
                "false_positive_risk": 0.25,
                "coverage": 0.8,
                "platform_support": 0.95,
                "query_cost": 0.3,
                "verification_value": 0.9,
                "final": 0.84,
            },
            "platform_mapping": [{"collector": task.get("collector"), "query": task.get("query")}],
        }
        for task in tasks
    ]
