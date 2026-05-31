"""strategy_agent MCP tool implementations."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agents.strategy_agent.hint_applier import apply_memory_hints as apply_hints
from agents.strategy_agent.skill_loader import list_available_skills, load_skill_metadata, load_skill_prompt
from agents.strategy_agent.strategy_bridge import load_strategy_file, validate_strategy_tasks
from osint_ai.ai.ai_output_validation import validate_query_intents, validate_target_profile
from agents.strategy_agent.strategy_generator import generate_strategy
from agents.strategy_agent.strategy_library import load_base_strategy, render_strategy_variables
from agents.strategy_memory_agent.taxonomy import normalize_target_category
from osint_mcp.memory_server.tools import retrieve_strategy_hints


PROJECT_ROOT = Path(__file__).resolve().parents[2]
# strategies/ 现在只放种类模板；生成的迭代策略属于运行产物，写入 output/。
GENERATED_STRATEGY_DIR = PROJECT_ROOT / "output" / "strategy_agent" / "generated"


def ping() -> dict[str, Any]:
    return {"ok": True, "message": "strategy-agent pong"}


def build_strategy(target: str, size: int = 100) -> dict[str, Any]:
    return _with_query_intents(generate_strategy(target=target, size=size))


def build_strategy_with_hints(target: str, hints: list[dict[str, Any]], size: int = 100) -> dict[str, Any]:
    strategy = generate_strategy(target=target, size=size)
    return _with_query_intents(apply_hints(strategy, hints))


def build_strategy_from_template(target: str, target_type: str = "generic", size: int = 100) -> dict[str, Any]:
    strategy = _base_strategy_for_target(target=target, target_type=target_type, size=size)
    return _with_query_intents(validate_strategy_object(strategy)["strategy"])


def build_strategy_from_memory(
    target: str,
    target_type: str | None = None,
    target_category: str | None = None,
    region: str | None = None,
    size: int = 100,
    limit: int = 10,
) -> dict[str, Any]:
    hints_result = _retrieve_memory_hints(
        target=target,
        target_type=target_type,
        target_category=target_category,
        region=region,
        limit=limit,
    )
    strategy = _base_strategy_for_target(target=target, target_type=target_type or target_category or "generic", size=size)
    strategy = apply_hints(strategy, hints_result["hints"])
    strategy = _with_query_intents(strategy)
    strategy["strategy_memory"] = {
        "target_type": target_type,
        "target_category": hints_result["target_category"],
        "region": region,
        "scope": hints_result["scope"],
        "sample_runs": hints_result.get("sample_runs", 0),
        "hint_count": hints_result["hint_count"],
        "feature_path": hints_result.get("feature_path"),
        "hints": hints_result["hints"],
    }
    return strategy


def build_and_save_strategy_from_memory(
    target: str,
    target_type: str | None = None,
    target_category: str | None = None,
    region: str | None = None,
    size: int = 100,
    limit: int = 10,
    output_path: str | None = None,
) -> dict[str, Any]:
    strategy = build_strategy_from_memory(
        target=target,
        target_type=target_type,
        target_category=target_category,
        region=region,
        size=size,
        limit=limit,
    )
    saved = save_strategy_object(strategy, output_path=output_path or f"output/strategy_agent/generated/{_safe_filename(target)}.iterated.json")
    return saved | {
        "strategy_memory": strategy.get("strategy_memory") or {},
    }


def apply_memory_hints(strategy: dict[str, Any], hints: list[dict[str, Any]]) -> dict[str, Any]:
    return apply_hints(strategy, hints)


def validate_strategy_object(strategy: dict[str, Any]) -> dict[str, Any]:
    tasks = strategy.get("tasks")
    if not isinstance(tasks, list):
        raise ValueError("strategy.tasks must be a list")
    safe_tasks = validate_strategy_tasks(tasks)
    collectors: dict[str, int] = {}
    for task in safe_tasks:
        collector = str(task.get("collector") or "unknown")
        collectors[collector] = collectors.get(collector, 0) + 1
    return {
        "valid": True,
        "target": strategy.get("target"),
        "task_count": len(safe_tasks),
        "collectors": collectors,
        "strategy": {"target": strategy.get("target"), "query_intents": strategy.get("query_intents") or _query_intents_from_tasks(str(strategy.get("target") or ""), safe_tasks), "tasks": safe_tasks},
    }


def validate_strategy_file(path: str) -> dict[str, Any]:
    return validate_strategy_object(load_strategy_file(path))


def validate_target_profile_object(profile: dict[str, Any]) -> dict[str, Any]:
    """确定性校验 target_intelligence 输出的 target_profile，供 agent 自检。"""
    errors = validate_target_profile(profile)
    return {"valid": not errors, "errors": errors}


def validate_query_intents_object(query_intents: Any) -> dict[str, Any]:
    """确定性校验 query_intelligence 输出的 query_intents，供 agent 自检。"""
    errors = validate_query_intents(query_intents)
    return {"valid": not errors, "errors": errors}


def save_strategy_object(strategy: dict[str, Any], output_path: str | None = None) -> dict[str, Any]:
    safe = validate_strategy_object(strategy)["strategy"]
    target = str(safe.get("target") or "strategy").strip().lower().rstrip(".")
    path = _strategy_output_path(output_path, target)
    payload = dict(safe)
    for key in ("query_intents", "strategy_memory", "memory_actions", "memory_cautions"):
        if key in strategy:
            payload[key] = strategy[key]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "saved": True,
        "path": path.as_posix(),
        "target": safe.get("target"),
        "task_count": len(safe.get("tasks") or []),
    }


def list_skills() -> dict[str, Any]:
    return {"skills": list_available_skills()}


def read_skill(skill_name: str, include_prompt: bool = True) -> dict[str, Any]:
    metadata = load_skill_metadata(skill_name)
    result = {
        "name": metadata["name"],
        "path": metadata["path"],
        "skill_md": metadata["skill_md"],
        "prompt_file": metadata["prompt_file"],
    }
    if include_prompt:
        result["prompt"] = load_skill_prompt(skill_name)
    return result


def _retrieve_memory_hints(
    target: str,
    target_type: str | None,
    target_category: str | None,
    region: str | None,
    limit: int,
) -> dict[str, Any]:
    category = normalize_target_category(target_type=target_type, target_category=target_category)
    exact = retrieve_strategy_hints(
        target=target,
        target_type=target_type,
        target_category=category,
        region=region,
        limit=limit,
    )
    if exact.get("hints"):
        return exact | {"target_category": category, "scope": "target"}
    regional = retrieve_strategy_hints(target_category=category, region=region, limit=limit) if region else {"hints": []}
    if regional.get("hints"):
        return regional | {"target_category": category, "scope": "category_region"}
    category_result = retrieve_strategy_hints(target_category=category, limit=limit)
    return category_result | {"target_category": category, "scope": "category"}


def _base_strategy_for_target(target: str, target_type: str, size: int) -> dict[str, Any]:
    normalized_target = target.strip().lower().rstrip(".")
    template = load_base_strategy(target_type)
    rendered = render_strategy_variables(
        template,
        {
            "target_name": normalized_target,
            "root_domain": normalized_target,
            "root_domains": [normalized_target],
            "target_type": target_type,
        },
    )
    rendered["target"] = normalized_target
    for task in rendered.get("tasks") or []:
        if task.get("collector") in {"fofa", "quake"} and "size" in task:
            task["size"] = min(int(task.get("size", size)), int(size))
    return _with_query_intents(rendered)


def _with_query_intents(strategy: dict[str, Any]) -> dict[str, Any]:
    result = dict(strategy)
    result["query_intents"] = result.get("query_intents") or _query_intents_from_tasks(str(result.get("target") or ""), list(result.get("tasks") or []))
    return result


def _query_intents_from_tasks(target: str, tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    intents: list[dict[str, Any]] = []
    for task in tasks:
        collector = task.get("collector")
        if collector not in {"fofa", "quake"}:
            continue
        query = str(task.get("query") or "")
        signals = _signals_from_query(query)
        intents.append(
            {
                "intent": _intent_name(signals),
                "scope": {"domain": target.strip().lower().rstrip(".")},
                "signals": signals,
                "purpose": task.get("purpose") or "根据目标范围和策略特征库发现测绘资产候选",
                "priority": task.get("priority", "medium"),
                "score": {
                    "target_relevance": 0.85,
                    "false_positive_risk": 0.35,
                    "coverage": 0.65,
                    "platform_support": 0.9,
                    "query_cost": 0.4,
                    "verification_value": 0.9,
                    "final": 0.76,
                },
                "platform_mapping": [{"collector": collector, "query": query}],
            }
        )
    return intents


def _signals_from_query(query: str) -> list[dict[str, str]]:
    fields = ("domain", "host", "title", "body", "server", "header", "url", "port", "protocol", "org", "icp", "cert", "icon_hash", "app", "product")
    signals: list[dict[str, str]] = []
    for field in fields:
        if field in query:
            signals.append({"field": field, "value": field})
    return signals or [{"field": "domain", "value": "root_domain"}]


def _intent_name(signals: list[dict[str, str]]) -> str:
    fields = {signal.get("field") for signal in signals}
    if fields & {"title", "body", "url"}:
        return "page_keyword_discovery"
    if fields & {"server", "app", "product", "protocol", "port", "header"}:
        return "technology_discovery"
    if fields & {"org", "icp", "cert"}:
        return "organization_discovery"
    if fields & {"icon_hash"}:
        return "icon_discovery"
    return "domain_discovery"


def _safe_filename(value: str) -> str:
    safe = "".join(char if char.isalnum() or char in {"-", "_", "."} else "_" for char in value.strip().lower())
    return safe.strip("._") or "strategy"


def _strategy_output_path(output_path: str | None, target: str) -> Path:
    if output_path:
        candidate = Path(output_path).expanduser()
        if not candidate.is_absolute():
            candidate = PROJECT_ROOT / candidate
        candidate = candidate.resolve()
    else:
        candidate = (GENERATED_STRATEGY_DIR / f"{target}.memory_updated.json").resolve()
    root = GENERATED_STRATEGY_DIR.resolve()
    if not _is_relative_to(candidate, root):
        raise ValueError("output_path must be under output/strategy_agent/generated")
    if candidate.suffix.lower() != ".json":
        raise ValueError("output_path must be a JSON file")
    return candidate


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False
