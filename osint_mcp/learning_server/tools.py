"""strategy_learning_agent MCP tool implementations."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agents.strategy_learning_agent.learner import learn_from_collect_result
from agents.strategy_learning_agent.profile_builder import build_learning_config, profile_to_dict
from osint_ai.ai.ai_output_validation import validate_learning_profile
from osint_mcp.memory_server.tools import propose_canonicalization, remember_lessons


PROJECT_ROOT = Path(__file__).resolve().parents[2]
READABLE_ROOTS = (
    PROJECT_ROOT / "output" / "collect_agent",
    PROJECT_ROOT / "examples",
)


def ping() -> dict[str, Any]:
    return {"ok": True, "message": "strategy-learning-agent pong"}


def build_learning_profile(ai_profile: dict[str, Any]) -> dict[str, Any]:
    config = build_learning_config(ai_profile)
    return {"learning_config": profile_to_dict(config)}


def validate_learning_profile_object(profile: dict[str, Any]) -> dict[str, Any]:
    """确定性校验 learning_profile skill 输出，供 agent 自检。"""
    errors = validate_learning_profile(profile)
    return {"valid": not errors, "errors": errors}


def learn_from_collect_json(
    target: str,
    target_type: str,
    collect_result_path: str,
    region: str | None = None,
    learning_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    path = _readable_path(collect_result_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    lessons = learn_from_collect_result(
        target=target,
        target_type=target_type,
        collect_result=data,
        region=region,
        config=learning_config,
    )
    return {
        "target": target,
        "target_type": target_type,
        "region": region,
        "collect_result_path": path.as_posix(),
        "lesson_count": len(lessons),
        "lessons": [lesson.to_dict() for lesson in lessons],
    }


def learn_and_remember_from_collect_json(
    target: str,
    target_type: str,
    collect_result_path: str,
    region: str | None = None,
    learning_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    learned = learn_from_collect_json(
        target=target,
        target_type=target_type,
        collect_result_path=collect_result_path,
        region=region,
        learning_config=learning_config,
    )
    stored = remember_lessons(learned["lessons"])
    return learned | {
        "memory": stored,
    }


def learn_and_propose_from_collect_json(
    target: str,
    target_type: str,
    collect_result_path: str,
    region: str | None = None,
    learning_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Learn lessons, then surface the residual terms that need AI semantic dedup.

    Step 1 of the AI residual flow: returns lessons plus a canonicalization
    request (residual new terms + existing canonicals per field). The agent then
    runs the term_canonicalizer skill on the request and calls
    remember_lessons(lessons, alias_map=...). Writes nothing here.
    """
    learned = learn_from_collect_json(
        target=target,
        target_type=target_type,
        collect_result_path=collect_result_path,
        region=region,
        learning_config=learning_config,
    )
    return learned | {"canonicalization": propose_canonicalization(learned["lessons"])}


def learn_from_collect_data(
    target: str,
    target_type: str,
    collect_result: dict[str, Any],
    region: str | None = None,
    learning_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    lessons = learn_from_collect_result(
        target=target,
        target_type=target_type,
        collect_result=collect_result,
        region=region,
        config=learning_config,
    )
    return {
        "target": target,
        "target_type": target_type,
        "region": region,
        "lesson_count": len(lessons),
        "lessons": [lesson.to_dict() for lesson in lessons],
    }


def _readable_path(path: str) -> Path:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    candidate = candidate.resolve()
    if candidate.suffix.lower() != ".json":
        raise ValueError("only JSON files can be read")
    if not candidate.exists():
        raise FileNotFoundError("path does not exist")
    if candidate.name.lower() == ".env":
        raise ValueError("refuse to read .env")
    if not any(_is_relative_to(candidate, root.resolve()) for root in READABLE_ROOTS):
        raise ValueError("path is outside learning-agent readable directories")
    return candidate


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False
