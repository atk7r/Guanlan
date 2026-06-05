"""Development collect workflow.

dev mode runs a small query set and writes one dev result JSON.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, List

from agents.collect_agent.asset_verification import query_tasks_only, verify_assets_sync
from agents.collect_agent.dev.query_benchmark import select_dev_queries
from agents.collect_agent.full.workflow_full import _prepare_probe_assets
from osint_ai.ai.semantic_cleaner import clean_assets
from osint_ai.normalizers.bridge import normalize_legacy_assets
from osint_ai.normalizers.cluster import cluster_assets
from osint_ai.ai.strategy_bridge import load_ai_strategy, validate_strategy_tasks
from osint_ai.ai.strategy_generator import generate_tasks
from agents.strategy_agent.strategy_library import build_tasks_from_template
from osint_ai.config import Settings
from osint_ai.dispatcher import dispatch_task
from osint_ai.error_log import ErrorRecorder
from osint_ai.rate_limiter import RateLimiter
from osint_ai.schemas import Asset


SCHEMA_VERSION = "1.0"
PROJECT_ROOT = Path(__file__).resolve().parents[3]
Progress = Callable[[str], None] | None


def run_dev_workflow(args: argparse.Namespace, environment_summary: dict[str, Any]) -> dict[str, Any]:
    """执行 dev workflow。"""
    started_at = _utc_now()
    target = _normalize_target(args.target)
    timestamp = _make_timestamp()
    dev_result_path = PROJECT_ROOT / "output" / "collect_agent" / "dev_results" / f"{target}_{timestamp}.json"
    tasks, reviewed_strategy_used = _load_tasks(args, target)
    settings = Settings.from_mode("dev")
    query_tasks = query_tasks_only(tasks)
    dev_tasks, skipped_tasks = select_dev_queries(query_tasks, max_execute_tasks=settings.max_assets)
    progress = getattr(args, "progress", None)
    _progress(progress, f"strategy 加载完成：总任务 {len(tasks)}，dev 将执行 {len(dev_tasks)}，跳过 {len(skipped_tasks)}")
    for skipped in skipped_tasks[:10]:
        _progress(progress, f"跳过任务：collector={skipped.get('collector')}，原因={skipped.get('reason')}")
    errors = ErrorRecorder()
    current_assets: List[Asset] = []
    queries_tested: list[dict[str, Any]] = []
    if dev_tasks:
        queries_tested, current_assets, verification_summary = _execute_dev_tasks(dev_tasks, errors, settings=settings, progress=progress)
    else:
        _progress(progress, "没有符合 dev mode 条件的高优先级 FOFA / Quake / zerozone / Hunter query 任务")
        verification_summary = {"input_assets": 0, "dns_targets": 0, "real_ip_targets": 0, "alive_probe_targets": 0, "dns_assets": 0, "real_ip_assets": 0, "alive_probe_assets": 0, "alive_probe_failures": 0, "unreachable_reasons": {}}

    finished_at = _utc_now()
    tls_summary = _tls_summary_from_queries(queries_tested)
    normalized_list = normalize_legacy_assets(current_assets)
    target_profile_cached = (PROJECT_ROOT / "output" / "target_profile.json").exists()
    skipped_modules = ["target_intelligence", "query_intelligence", "strategy_reviewer", "report_agent", "cleanup", "security_check"]
    payload = _base_payload(target, "dev", created_at=started_at) | {
        "updated_at": finished_at,
        "runtime_check": environment_summary,
        "queries_tested": queries_tested,
        "cache_used": {
            "target_profile": target_profile_cached,
            "reviewed_strategy": reviewed_strategy_used,
        },
        "skipped_modules": skipped_modules,
        "assets": [asset.to_dict() for asset in current_assets],
        "normalized_assets": [asset.to_dict() for asset in normalized_list],
        "asset_clusters": cluster_assets(normalized_list, target),
        "tls_summary": tls_summary,
        "verification_summary": verification_summary,
        "errors": [record.__dict__ for record in errors.records],
        "summary": {
            "status": "ok",
            "strategy_path": getattr(args, "strategy", None) or "种类模板（strategies/<target_type>.json）",
            "task_count": len(tasks),
            "dev_task_count": len(dev_tasks),
            "asset_count": len(current_assets),
            "error_count": errors.failed_count,
            "skipped_count": errors.skipped_count + len(skipped_tasks),
            "success_tasks": len(dev_tasks),
            "failed_tasks": errors.failed_count,
            "skipped_tasks": len(skipped_tasks),
            "skipped_query_tasks": skipped_tasks,
            "tls_summary": tls_summary,
            "verification_summary": verification_summary,
        },
    }
    _write_json(dev_result_path, payload)
    return payload | {"paths": {"dev_result": dev_result_path.as_posix()}}


def _load_tasks(args: argparse.Namespace, target: str) -> tuple[list[dict[str, Any]], bool]:
    if getattr(args, "strategy", None):
        return load_ai_strategy(args.strategy), True
    template_tasks = build_tasks_from_template(target, getattr(args, "target_type", None))
    if template_tasks:
        return validate_strategy_tasks(template_tasks), False
    return validate_strategy_tasks(generate_tasks(target, size=min(getattr(args, "size", 10), 10))), False


def _execute_dev_tasks(tasks: list[dict[str, Any]], errors: ErrorRecorder, settings: Settings, progress: Progress = None) -> tuple[list[dict[str, Any]], list[Asset], dict[str, int]]:
    rate_limiter = RateLimiter(intervals=settings.rate_limits)
    assets: list[Asset] = []
    queries_tested: list[dict[str, Any]] = []
    for index, task in enumerate(tasks, start=1):
        collector = str(task.get("collector") or "unknown")
        query_assets: list[Asset] = []
        query = _short_text(task.get("query"))
        _progress(progress, f"任务 {index}/{len(tasks)} 开始：collector={collector}，size={task.get('size')}，query={query}")
        try:
            _progress(progress, f"任务 {index}/{len(tasks)} 调用 collector：{collector}")
            query_assets = clean_assets(dispatch_task(task, settings=settings, rate_limiter=rate_limiter))
            assets.extend(query_assets)
            _progress(progress, f"任务 {index}/{len(tasks)} collector 返回资产 {len(query_assets)} 个")
        except Exception as exc:  # noqa: BLE001
            _progress(progress, f"任务 {index}/{len(tasks)} 执行失败：{exc.__class__.__name__}")
            errors.add(
                collector,
                task,
                exc.__class__.__name__,
                "dev mode query benchmark 执行失败",
                "检查 query 语法、网络和本地 collector 配置",
                status="failed",
            )
        stats = _query_asset_statistics(query_assets)
        _progress(
            progress,
            f"任务 {index}/{len(tasks)} 完成：assets={stats['total_hits']}，noise={stats['noise_assets']}",
        )
        queries_tested.append(
            {
                "collector": collector,
                "query": task.get("query"),
                "size": task.get("size"),
                "priority": task.get("priority"),
                "confirmed_assets": [],
                "statistics": stats,
            }
        )
    probe_assets = _prepare_probe_assets(assets, settings.max_assets)
    _progress(progress, f"canonical_key 去重后资产 {len(probe_assets)} 个，开始 DNS / real_ip / alive_probe 分流验证")
    verification_assets, verification_summary = verify_assets_sync(probe_assets, settings)
    return queries_tested, clean_assets(normalize_legacy_assets([*probe_assets, *verification_assets])), verification_summary


def _tls_summary_from_queries(queries_tested: list[dict[str, Any]]) -> dict[str, int]:
    summary = {"checked": 0, "san_mismatch": 0, "expired": 0, "self_signed": 0, "protocol_error": 0}
    for query in queries_tested:
        for asset in query.get("confirmed_assets") or []:
            if not isinstance(asset, dict):
                continue
            if "tls_error" not in asset:
                continue
            summary["checked"] += 1
            error = asset.get("tls_error")
            if error in summary:
                summary[error] += 1
    return summary


def _query_asset_statistics(query_assets: list[Asset]) -> dict[str, Any]:
    total = len(query_assets)
    high_value_count = sum(
        1 for asset in query_assets if _is_high_value(asset, (asset.metadata or {}).get("title"))
    )
    noise_count = sum(1 for asset in query_assets if "噪音资产" in asset.tags)
    return {
        "total_hits": total,
        "confirmed_count": 0,
        "alive_assets": 0,
        "dead_assets": 0,
        "high_value_assets": high_value_count,
        "noise_assets": noise_count,
        "alive_rate": 0.0,
        "high_value_rate": _rate(high_value_count, total),
        "noise_rate": _rate(noise_count, total),
    }


def _is_high_value(asset: Asset, title: object) -> bool:
    haystack = " ".join([asset.asset, str(title or ""), " ".join(asset.tags or [])]).lower()
    keywords = ("sso", "cas", "vpn", "oa", "gitlab", "jenkins", "harbor", "api", "admin", "auth", "login", "教务", "图书馆")
    return any(keyword in haystack for keyword in keywords)


def _rate(count: int, total: int) -> float:
    return round(count / total, 4) if total else 0.0


def _progress(progress: Progress, message: str) -> None:
    if progress:
        progress(message)


def _short_text(value: object, limit: int = 160) -> str:
    text = str(value or "").replace("\n", " ").replace("\r", " ").strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _base_payload(target: str, mode: str, created_at: str | None = None) -> dict[str, Any]:
    now = created_at or _utc_now()
    return {
        "schema_version": SCHEMA_VERSION,
        "created_at": now,
        "updated_at": now,
        "target": target,
        "mode": mode,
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
