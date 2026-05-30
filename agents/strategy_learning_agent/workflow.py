"""Standalone learning + memory workflow.

Learning and memory are intentionally decoupled from the collect workflow
(``main.py`` only does collect -> verify -> report). This module is the single
entry point for the "learn from a collect result, then merge into the category
feature store" pipeline, usable from a CLI launcher, tests, or the MCP layer.

Design constraints (see CLAUDE.md):
- Code never calls an LLM. The optional AI semantic merge map (*alias_map*) is
  passed in as data and only applied when ``[strategy_memory] semantic_dedup``
  is enabled in config.ini.
- Surface (deterministic) normalization + the config-driven resolver live in
  ``osint_mcp.memory_server.tools``; we reuse them so the standalone path and the
  MCP path behave identically.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agents.strategy_learning_agent.learner import learn_from_collect_result
from osint_mcp.memory_server.tools import propose_canonicalization, remember_lessons


PROJECT_ROOT = Path(__file__).resolve().parents[2]
COLLECT_DIR = PROJECT_ROOT / "output" / "collect_agent"
EXAMPLES_DIR = PROJECT_ROOT / "examples"
SUMMARY_DIR = PROJECT_ROOT / "output" / "strategy_learning_agent"
READABLE_ROOTS = (COLLECT_DIR, EXAMPLES_DIR)


def run_learning_workflow(
    target: str,
    target_type: str,
    collect_result_path: str,
    region: str | None = None,
    learning_config: dict[str, Any] | None = None,
    alias_map: dict[str, Any] | None = None,
    write_memory: bool = True,
) -> dict[str, Any]:
    """Learn lessons from a collect JSON and (optionally) merge into the feature store.

    Returns a summary dict. When *write_memory* is False, nothing is written and
    the residual canonicalization proposal is returned instead (dry run / the
    "propose" half of the AI residual flow).
    """
    path = _readable_path(collect_result_path)
    data = json.loads(path.read_text(encoding="utf-8"))

    lessons = learn_from_collect_result(
        target=target,
        target_type=target_type,
        collect_result=data,
        region=region,
        config=learning_config,
    )
    lesson_dicts = [lesson.to_dict() for lesson in lessons]

    result: dict[str, Any] = {
        "target": target,
        "target_type": target_type,
        "region": region,
        "collect_result_path": path.as_posix(),
        "lesson_count": len(lesson_dicts),
        "write_memory": write_memory,
    }

    if write_memory:
        result["memory"] = remember_lessons(lesson_dicts, alias_map=alias_map)
    else:
        # Dry run: surface residual terms an AI would need to judge, write nothing.
        result["canonicalization"] = propose_canonicalization(lesson_dicts)

    result["summary_path"] = _write_summary(target, result, lessons).as_posix()
    return result


def _write_summary(target: str, result: dict[str, Any], lessons: list[Any]) -> Path:
    """Write a UTF-8 human-readable summary so callers never re-parse JSON on Windows."""
    SUMMARY_DIR.mkdir(parents=True, exist_ok=True)
    safe = "".join(ch if ch.isalnum() or ch in {".", "-", "_"} else "_" for ch in target) or "target"
    out_path = SUMMARY_DIR / f"{safe}.learning_summary.txt"

    lines = [
        f"target={result['target']}  target_type={result['target_type']}  region={result['region']}",
        f"collect_result={result['collect_result_path']}",
        f"lesson_count={result['lesson_count']}  write_memory={result['write_memory']}",
    ]
    for lesson in lessons:
        metric = lesson.metrics
        kw = ", ".join(list(metric.learned_keywords)[:6])
        lines.append(
            f"  [{lesson.collector}] effect={lesson.effect} score={lesson.score} "
            f"hits={metric.hits} confirmed={metric.confirmed} pending={metric.pending} "
            f"high_value={metric.high_value}"
        )
        if kw:
            lines.append(f"      keywords: {kw}")
    mem = result.get("memory")
    if mem:
        for upd in mem.get("updates", []):
            lines.append(
                f"  memory<-{upd.get('target_category')}: lessons={upd.get('lesson_count')} "
                f"sample_runs={upd.get('sample_runs')} path={upd.get('path')}"
            )
    canon = result.get("canonicalization")
    if canon:
        lines.append(
            f"  canonicalization(dry-run): semantic_dedup={canon.get('semantic_dedup')} "
            f"categories={list((canon.get('categories') or {}).keys())}"
        )
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def _readable_path(path: str) -> Path:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    candidate = candidate.resolve()
    if candidate.suffix.lower() != ".json":
        raise ValueError("only JSON files can be read")
    if not candidate.exists():
        raise FileNotFoundError(f"path does not exist: {candidate}")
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
