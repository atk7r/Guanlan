"""Full collect workflow.

full mode writes the main JSON consumed by report_agent.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List

from agents.collect_agent.asset_verification import query_tasks_only, verify_assets_async
from osint_ai.ai.semantic_cleaner import clean_assets
from osint_ai.collectors.dnsx import dnsx_available, resolve_dns
from osint_ai.normalizers.bridge import normalize_legacy_assets
from osint_ai.normalizers.cluster import cluster_assets
from osint_ai.normalizers.wildcard import collapse_wildcards, prune_wildcard_noise
from osint_ai.ai.strategy_bridge import load_ai_strategy, validate_strategy_tasks
from osint_ai.ai.strategy_generator import generate_tasks
from agents.strategy_agent.strategy_library import build_tasks_from_template
from osint_ai.config import Settings
from osint_ai.dispatcher import async_dispatch_tasks
from osint_ai.error_log import ErrorRecorder
from osint_ai.schemas import Asset
from osint_ai.worker_pool import ExecutionSummary


SCHEMA_VERSION = "1.0"
PROJECT_ROOT = Path(__file__).resolve().parents[3]


def run_collect_pipeline(args: argparse.Namespace, environment_summary: dict[str, Any], *, mode: str) -> dict[str, Any]:
    """执行采集 workflow（full/dev 共用同一管线），返回 collect_result/dev_result payload。"""
    if mode not in {"full", "dev"}:
        raise ValueError("mode must be full or dev")
    started_at = _utc_now()
    target = _normalize_target(args.target)
    timestamp = _make_timestamp()
    subdir = "dev_results" if mode == "dev" else "full_results"
    result_path = PROJECT_ROOT / "output" / "collect_agent" / subdir / f"{target}_{timestamp}.json"
    tasks = _load_tasks(args, target)
    query_tasks = query_tasks_only(tasks)
    roots = _roots_from_tasks(tasks, target)
    memory_writer = MemoryResultWriter()
    errors = ErrorRecorder()
    settings = Settings.from_mode(mode)
    summary = asyncio.run(_dispatch_query_phases(query_tasks, settings=settings, writer=memory_writer, errors=errors))
    normalized_assets = normalize_legacy_assets(memory_writer.assets)
    wildcard_resolver = (lambda hosts: resolve_dns(hosts, timeout=settings.timeout)) if dnsx_available() else None
    normalized_assets, pre_pruned = prune_wildcard_noise(
        normalized_assets, target, roots=roots, resolve_fn=wildcard_resolver
    )
    probe_assets = normalized_assets[: settings.max_assets]
    verification_assets, verification_summary = asyncio.run(verify_assets_async(probe_assets, settings))

    current_assets: List[Asset] = clean_assets(normalize_legacy_assets([*probe_assets, *verification_assets]))
    # 泛解析塌缩:把通配噪音子域收敛成代表 + 簇明细(dnsx 可用走主动探测，否则按占比被动判定)
    current_assets, wildcard_clusters = collapse_wildcards(
        current_assets, target, roots=roots, resolve_fn=wildcard_resolver, pre_pruned=pre_pruned
    )
    normalized_list = normalize_legacy_assets(current_assets)

    finished_at = _utc_now()
    payload = _base_payload(target, mode, created_at=started_at) | {
        "updated_at": finished_at,
        "runtime_check": environment_summary,
        "strategy_summary": _strategy_summary(tasks, query_tasks, getattr(args, "strategy", None)),
        "verification_summary": verification_summary,
        "assets": [asset.to_dict() for asset in current_assets],
        "normalized_assets": [asset.to_dict() for asset in normalized_list],
        "asset_clusters": cluster_assets(normalized_list, target),
        "wildcard_clusters": wildcard_clusters,
        "errors": [record.__dict__ for record in errors.records],
        "summary": {
            "status": "ok",
            "task_count": len(tasks),
            "query_task_count": len(query_tasks),
            "asset_count": len(current_assets),
            "error_count": errors.failed_count,
            "skipped_count": errors.skipped_count,
            "success_tasks": summary.success_tasks,
            "failed_tasks": summary.failed_tasks,
            "skipped_tasks": summary.skipped_tasks,
            "verification_summary": verification_summary,
        },
    }
    _write_json(result_path, payload)
    path_key = "dev_result" if mode == "dev" else "collect_result"
    return payload | {"paths": {path_key: result_path.as_posix()}}


def run_full_workflow(args: argparse.Namespace, environment_summary: dict[str, Any]) -> dict[str, Any]:
    """执行正式采集 workflow，返回 collect_result payload。"""
    return run_collect_pipeline(args, environment_summary, mode="full")


def _prepare_probe_assets(assets: list[Asset], max_assets: int) -> list[Asset]:
    """Normalize platform hits, merge by canonical_key, then cap unique assets before probing.

    full workflow 已内联(归一→剪枝→截断);此函数仍供 dev workflow 复用。
    """
    return normalize_legacy_assets(assets)[:max_assets]


async def _dispatch_query_phases(
    query_tasks: list[dict[str, Any]],
    settings: Settings,
    writer: MemoryResultWriter,
    errors: ErrorRecorder,
) -> ExecutionSummary:
    """Run FOFA/Quake/0.zone first, then optional Hunter as domestic supplement."""
    primary_tasks = [task for task in query_tasks if str(task.get("collector") or "").lower() != "hunter"]
    hunter_tasks = [task for task in query_tasks if str(task.get("collector") or "").lower() == "hunter"]
    total = ExecutionSummary()
    for phase_tasks in (primary_tasks, hunter_tasks):
        if not phase_tasks:
            continue
        summary = await async_dispatch_tasks(phase_tasks, settings=settings, writer=writer, errors=errors)
        total.success_tasks += summary.success_tasks
        total.failed_tasks += summary.failed_tasks
        total.skipped_tasks += summary.skipped_tasks
        total.total_tasks += summary.total_tasks
    return total


def _load_tasks(args: argparse.Namespace, target: str) -> list[dict[str, Any]]:
    if getattr(args, "strategy", None):
        return load_ai_strategy(args.strategy)
    template_tasks = build_tasks_from_template(target, getattr(args, "target_type", None))
    if template_tasks:
        return validate_strategy_tasks(template_tasks)
    return validate_strategy_tasks(generate_tasks(target, size=getattr(args, "size", 100)))


_DOMAIN_QUERY_RE = re.compile(r'domain\s*[:=]\s*"([^"]+)"', re.IGNORECASE)


def _roots_from_tasks(tasks: list[dict[str, Any]], target: str) -> list[str]:
    roots: list[str] = []

    def add(value: object) -> None:
        root = str(value or "").strip().lower().rstrip(".")
        if root and root not in roots:
            roots.append(root)

    add(target)
    for task in tasks:
        query = str(task.get("query") or "")
        for match in _DOMAIN_QUERY_RE.finditer(query):
            add(match.group(1))
    return roots


class MemoryResultWriter:
    """内存结果写入器，避免 full 默认产生 JSONL 训练文件。"""

    def __init__(self) -> None:
        self.assets: list[Asset] = []

    async def write_assets(self, assets: list[Asset]) -> None:
        self.assets.extend(assets)


def _base_payload(target: str, mode: str, created_at: str | None = None) -> dict[str, Any]:
    now = created_at or _utc_now()
    return {
        "schema_version": SCHEMA_VERSION,
        "created_at": now,
        "updated_at": now,
        "target": target,
        "mode": mode,
    }


def _strategy_summary(tasks: list[dict[str, Any]], query_tasks: list[dict[str, Any]], strategy_path: str | None) -> dict[str, Any]:
    collectors: dict[str, int] = {}
    for task in tasks:
        collector = str(task.get("collector") or "unknown")
        collectors[collector] = collectors.get(collector, 0) + 1
    return {
        "strategy_path": strategy_path or "种类模板（strategies/<target_type>.json）或内置规则",
        "task_count": len(tasks),
        "query_task_count": len(query_tasks),
        "collectors": collectors,
    }


def _write_json(path: str | Path, payload: dict[str, Any]) -> Path:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return output_path


def _normalize_target(target: str) -> str:
    return target.strip().lower().rstrip(".")


def _make_timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d_%H%M%S")


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
