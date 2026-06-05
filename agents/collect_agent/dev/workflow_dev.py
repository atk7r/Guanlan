"""Development collect workflow.

dev mode runs a small query set and writes one dev result JSON.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, List
from urllib.parse import urlparse

from agents.collect_agent.asset_verification import query_tasks_only, verify_assets_sync
from agents.collect_agent.dev.query_benchmark import select_dev_queries
from agents.collect_agent.full.workflow_full import _prepare_probe_assets
from osint_ai.ai.semantic_cleaner import clean_assets
from osint_ai.normalizers.bridge import normalize_legacy_assets
from osint_ai.normalizers.cluster import cluster_assets
from osint_ai.collectors.alive_probe import inspect_tls_certificate, probe_target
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


def _confirm_asset(asset: Asset, settings: Settings) -> dict[str, Any]:
    probe_url = _asset_probe_url(asset)
    tls_result = inspect_tls_certificate(probe_url or asset.asset, timeout=3.0) if str(probe_url or asset.asset).startswith("https://") else {"tls_error": None, "san": []}
    asset.tls_error = tls_result.get("tls_error")  # type: ignore[assignment]
    asset.metadata = dict(asset.metadata or {})
    asset.metadata["tls_error"] = tls_result.get("tls_error")
    asset.metadata["tls_san"] = tls_result.get("san") or []
    probed = probe_target(probe_url, settings=settings) if probe_url else None
    metadata = dict(asset.metadata or {})
    probe_metadata = dict(probed.metadata or {}) if probed else {}
    status_code = probe_metadata.get("status_code") or metadata.get("status_code")
    title = probe_metadata.get("title") or metadata.get("title")
    server = probe_metadata.get("server") or metadata.get("server")
    redirect_url = probe_metadata.get("final_url") or metadata.get("final_url")
    favicon_hash = probe_metadata.get("favicon_hash") or metadata.get("favicon_hash")
    tls = probe_metadata.get("tls") or metadata.get("tls") or {"https": str(redirect_url or probe_url).startswith("https://")}
    tls_error = probe_metadata.get("tls_error") or metadata.get("tls_error") or tls_result.get("tls_error")
    tls_san = probe_metadata.get("tls_san") or metadata.get("tls_san") or tls_result.get("san") or []
    alive = _status_alive(status_code)
    noise = _is_noise(asset, status_code, title)
    high_value = _is_high_value(asset, title)
    confirmation_score = _confirmation_score(alive, high_value, noise, status_code, title, favicon_hash)
    parsed = urlparse(str(redirect_url or probe_url or asset.asset))
    host = parsed.hostname or str(metadata.get("ip") or asset.asset)
    return {
        "host": host,
        "url": str(redirect_url or probe_url or asset.asset),
        "source": asset.source,
        "alive": alive,
        "status_code": status_code,
        "title": title,
        "server": server,
        "tls": tls,
        "tls_error": tls_error,
        "tls_san": tls_san,
        "redirect_url": redirect_url,
        "content_length": probe_metadata.get("content_length") or metadata.get("content_length"),
        "favicon_hash": favicon_hash,
        "asset_type": asset.asset_type,
        "high_value": high_value,
        "noise": noise,
        "confirmation_score": confirmation_score,
    }


def _confirm_assets_concurrently(
    query_assets: list[Asset],
    settings: Settings,
    task_index: int,
    task_total: int,
    progress: Progress = None,
) -> list[dict[str, Any]]:
    """Confirm assets concurrently according to config.ini probe_workers."""
    if not query_assets:
        return []
    confirmed_assets: list[dict[str, Any] | None] = [None] * len(query_assets)
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=settings.probe_workers)
    try:
        futures = [executor.submit(_confirm_asset, asset, settings) for asset in query_assets]
        for asset_index, (asset, future) in enumerate(zip(query_assets, futures), start=1):
            _progress(progress, f"任务 {task_index}/{task_total} 探活确认 {asset_index}/{len(query_assets)}：{_short_text(asset.asset, 100)}")
            try:
                confirmed = future.result(timeout=settings.asset_timeout)
            except concurrent.futures.TimeoutError:
                future.cancel()
                confirmed = _dead_confirmation(asset, "probe_timeout")
            except Exception as exc:  # noqa: BLE001
                # 单个资产探活异常（如 RemoteDisconnected）降级为不可达，不中断整轮采集
                confirmed = _dead_confirmation(asset, f"probe_error:{exc.__class__.__name__}")
            confirmed_assets[asset_index - 1] = confirmed
            _progress(
                progress,
                "任务 "
                f"{task_index}/{task_total} 探活结果 {asset_index}/{len(query_assets)}："
                f"alive={confirmed.get('alive')}，status={confirmed.get('status_code')}，"
                f"score={confirmed.get('confirmation_score')}",
            )
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return [item for item in confirmed_assets if item is not None]


def _dead_confirmation(asset: Asset, reason: str) -> dict[str, Any]:
    probe_url = _asset_probe_url(asset)
    tls_result = inspect_tls_certificate(probe_url or asset.asset, timeout=3.0) if str(probe_url or asset.asset).startswith("https://") else {"tls_error": None, "san": []}
    parsed = urlparse(str(probe_url or asset.asset))
    metadata = dict(asset.metadata or {})
    host = parsed.hostname or str(metadata.get("ip") or asset.asset)
    return {
        "host": host,
        "url": str(probe_url or asset.asset),
        "source": asset.source,
        "alive": False,
        "status_code": None,
        "title": None,
        "server": None,
        "tls": {"https": str(probe_url or "").startswith("https://")},
        "tls_error": tls_result.get("tls_error"),
        "tls_san": tls_result.get("san") or [],
        "redirect_url": None,
        "content_length": None,
        "favicon_hash": None,
        "asset_type": asset.asset_type,
        "high_value": _is_high_value(asset, None),
        "noise": True,
        "confirmation_score": 0.0,
        "skipped_reason": reason,
    }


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


def _asset_probe_url(asset: Asset) -> str:
    value = str(asset.asset or "").strip()
    if value.startswith(("http://", "https://")):
        return value
    if asset.asset_type in {"domain", "ip"} and value:
        port = (asset.metadata or {}).get("port")
        if port and str(port) not in {"80", "443"}:
            return f"http://{value}:{port}"
        return f"https://{value}"
    return value


def _confirmed_statistics(confirmed_assets: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(confirmed_assets)
    alive_count = sum(1 for item in confirmed_assets if item.get("alive"))
    high_value_count = sum(1 for item in confirmed_assets if item.get("high_value"))
    noise_count = sum(1 for item in confirmed_assets if item.get("noise"))
    return {
        "total_hits": total,
        "confirmed_count": sum(1 for item in confirmed_assets if item.get("confirmation_score", 0) >= 0.5),
        "alive_assets": alive_count,
        "dead_assets": total - alive_count,
        "high_value_assets": high_value_count,
        "noise_assets": noise_count,
        "alive_rate": _rate(alive_count, total),
        "high_value_rate": _rate(high_value_count, total),
        "noise_rate": _rate(noise_count, total),
    }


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


def _status_alive(status_code: object) -> bool:
    try:
        code = int(status_code)
    except (TypeError, ValueError):
        return False
    return 200 <= code < 500


def _is_high_value(asset: Asset, title: object) -> bool:
    haystack = " ".join([asset.asset, str(title or ""), " ".join(asset.tags or [])]).lower()
    keywords = ("sso", "cas", "vpn", "oa", "gitlab", "jenkins", "harbor", "api", "admin", "auth", "login", "教务", "图书馆")
    return any(keyword in haystack for keyword in keywords)


def _is_noise(asset: Asset, status_code: object, title: object) -> bool:
    try:
        code = int(status_code)
    except (TypeError, ValueError):
        code = None
    title_text = str(title or "").strip().lower()
    return bool("噪音资产" in asset.tags or code in {403, 404} or (asset.asset_type == "url" and not title_text))


def _confirmation_score(alive: bool, high_value: bool, noise: bool, status_code: object, title: object, favicon_hash: object) -> float:
    score = 0.2
    if alive:
        score += 0.4
    if high_value:
        score += 0.15
    if title:
        score += 0.1
    if favicon_hash:
        score += 0.05
    try:
        code = int(status_code)
    except (TypeError, ValueError):
        code = None
    if code and 200 <= code < 400:
        score += 0.1
    if noise:
        score -= 0.25
    return round(max(0.0, min(1.0, score)), 4)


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
