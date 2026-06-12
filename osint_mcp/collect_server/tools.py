"""collect_agent MCP tool implementations."""

from __future__ import annotations

import argparse
import json
import threading
import time
from pathlib import Path
from typing import Any, Callable

from agents.collect_agent.config_loader import resolve_mode
from agents.collect_agent.input.batch_loader import run_batch
from agents.collect_agent.reverify import reverify_hosts_in_payload
from agents.collect_agent.workflow import run_collect_workflow
from osint_ai.ai.strategy_bridge import load_strategy_file, validate_strategy_tasks
from osint_ai.config import Settings, setup_logging
from runtime.env_guard import ensure_environment_ready
from runtime.environment_cache import load_or_create_environment_cache, refresh_environment_cache


PROJECT_ROOT = Path(__file__).resolve().parents[2]
RESULT_DIRS = {
    "full": PROJECT_ROOT / "output" / "collect_agent" / "full_results",
    "dev": PROJECT_ROOT / "output" / "collect_agent" / "dev_results",
    "batch": PROJECT_ROOT / "output" / "collect_agent" / "batch",
}
MAX_INLINE_JSON_CHARS = 30000
Progress = Callable[[str], None] | None


def ping(progress: Progress = None) -> dict[str, Any]:
    _progress(progress, "collect-agent MCP 已响应 ping")
    return {"ok": True, "message": "pong"}


def check_env(refresh: bool = False, progress: Progress = None) -> dict[str, Any]:
    _progress(progress, "刷新运行环境缓存" if refresh else "读取运行环境缓存")
    if refresh:
        summary = refresh_environment_cache()
        detected = True
    else:
        summary, detected = load_or_create_environment_cache()
    return {"detected": detected, "environment": _sanitize_environment(summary)}


def validate_strategy(strategy_path: str, progress: Progress = None) -> dict[str, Any]:
    _progress(progress, f"读取 strategy：{strategy_path}")
    path = _project_path(strategy_path)
    strategy = load_strategy_file(path)
    tasks = validate_strategy_tasks(strategy.get("tasks") or [])
    collectors: dict[str, int] = {}
    for task in tasks:
        collector = str(task.get("collector") or "unknown")
        collectors[collector] = collectors.get(collector, 0) + 1
    return {
        "valid": True,
        "target": strategy.get("target"),
        "task_count": len(tasks),
        "collectors": collectors,
    }


def run_collect(
    target: str,
    strategy_path: str | None = None,
    target_type: str | None = None,
    progress: Progress = None,
) -> dict[str, Any]:
    mode = resolve_mode()
    _progress(progress, f"从 config.ini 解析采集模式：{mode}")
    _progress(progress, f"准备执行 {mode} 采集：target={target}")
    setup_logging("INFO")
    environment_summary, _ = ensure_environment_ready(refresh=False)
    resolved_strategy = str(_project_path(strategy_path)) if strategy_path else None
    if resolved_strategy:
        _progress(progress, f"使用 strategy：{_display_path(resolved_strategy)}")
    else:
        _progress(progress, f"未指定 strategy，将按 target_type={target_type or 'generic'} 读取种类模板")
    args = _make_args(
        target=target,
        strategy=resolved_strategy,
        target_type=target_type,
        mode=mode,
        progress=progress,
    )
    result = _call_with_heartbeat(
        run_collect_workflow,
        progress,
        f"{mode} collector 执行中",
        args,
        mode,
        environment_summary,
    )
    return _compact_result(result)


def run_batch_import(
    input_file: str,
    strategy_path: str | None = None,
    target_type: str | None = None,
    progress: Progress = None,
) -> dict[str, Any]:
    mode = resolve_mode()
    _progress(progress, f"从 config.ini 解析采集模式：{mode}")
    input_path = Path(input_file).expanduser().resolve()
    if not input_path.exists():
        raise FileNotFoundError("input_file does not exist")
    if input_path.name.lower() == ".env":
        raise ValueError("refuse to read .env")
    if input_path.suffix.lower() not in {".txt", ".md", ".csv", ".xlsx", ".xls", ".json"}:
        raise ValueError("unsupported input_file suffix")
    environment_summary, _ = ensure_environment_ready(refresh=False)
    args = _make_args(
        target=None,
        strategy=str(_project_path(strategy_path)) if strategy_path else None,
        target_type=target_type,
        mode=mode,
        input_file=input_path.as_posix(),
    )
    return _call_with_heartbeat(run_batch, progress, "batch workflow 执行中", args, mode, environment_summary)


def list_collect_results(kind: str = "full", limit: int = 20) -> dict[str, Any]:
    if kind not in RESULT_DIRS:
        raise ValueError("kind must be full, dev or batch")
    base = RESULT_DIRS[kind]
    if not base.exists():
        return {"kind": kind, "results": []}
    files = sorted(base.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[: max(1, min(int(limit), 100))]
    return {
        "kind": kind,
        "results": [{"path": p.as_posix(), "size": p.stat().st_size, "modified_at": int(p.stat().st_mtime)} for p in files],
    }


def read_collect_json(path: str, view: str = "summary", offset: int = 0, limit: int = 50) -> dict[str, Any]:
    result_path = _readable_path(path)
    if result_path.suffix.lower() != ".json":
        raise ValueError("only JSON files can be read")
    raw_text = result_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    view = (view or "summary").strip().lower()
    offset = max(0, int(offset))
    limit = max(1, min(int(limit), 200))
    base = {"path": result_path.as_posix(), "size": result_path.stat().st_size, "view": view}
    if view == "summary":
        return base | {"data": _summarize_collect_json(data)}
    if view == "assets":
        return base | _slice_items(data, "assets", offset, limit, compact=_compact_asset)
    if view == "errors":
        return base | _slice_items(data, "errors", offset, limit)
    if view == "tasks":
        tasks = (data.get("strategy") or {}).get("tasks") or data.get("tasks") or []
        return base | _paginate("tasks", tasks, offset, limit)
    if view == "full":
        if len(raw_text) > MAX_INLINE_JSON_CHARS:
            return base | {
                "truncated": True,
                "message": "JSON 文件较大，已拒绝直接返回完整内容；请使用 view=summary/assets/errors/tasks 分页读取，或把 path 直接交给 report-agent.generate_report。",
                "data": _summarize_collect_json(data),
            }
        return base | {"data": data}
    raise ValueError("view must be summary, assets, errors, tasks or full")


def reverify_hosts(input_path: str, hosts: list[str], progress: Progress = None) -> dict[str, Any]:
    """对指定 host 补一次确定性探测，把新鲜可达性回填进 collect JSON（写出 *_reverified.json）。

    供自主运营在 AI 判为 needs_human / 未探测的资产上「自己查→回填」：补探后若 200/302/401
    且标题有意义，确定性可达性层合法升为「已确认可达」；仍判不了的才落人工。不调用 LLM。
    """
    if not isinstance(hosts, list) or not hosts:
        raise ValueError("hosts must be a non-empty list")
    result_path = _readable_path(input_path)
    if result_path.suffix.lower() != ".json":
        raise ValueError("only JSON collect results can be reverified")
    _progress(progress, f"准备重验 {len(hosts)} 个 host（补确定性探测）")
    setup_logging("INFO")
    ensure_environment_ready(refresh=False)
    payload = json.loads(result_path.read_text(encoding="utf-8"))
    settings = Settings.from_mode(str(payload.get("mode") or "full"))
    new_payload, summary = _call_with_heartbeat(
        reverify_hosts_in_payload, progress, "重验探测执行中", payload, hosts, settings=settings
    )
    out_path = result_path.with_name(f"{result_path.stem}_reverified.json")
    out_path.write_text(json.dumps(new_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "input_path": result_path.as_posix(),
        "output_path": out_path.as_posix(),
        "reverified_hosts": summary.get("reverified_hosts", 0),
        "changed": summary.get("changed", 0),
        "changes": summary.get("changes", []),
    }


def _make_args(**overrides: Any) -> argparse.Namespace:
    defaults = {
        "target": None,
        "strategy": None,
        "target_type": None,
        "input_file": None,
        "mode": None,
        "progress": None,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def _compact_result(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": result.get("schema_version"),
        "target": result.get("target"),
        "mode": result.get("mode"),
        "created_at": result.get("created_at"),
        "updated_at": result.get("updated_at"),
        "summary": result.get("summary") or {},
        "paths": result.get("paths") or {},
    }


def _summarize_collect_json(data: dict[str, Any]) -> dict[str, Any]:
    assets = data.get("assets") or []
    errors = data.get("errors") or []
    source_counts: dict[str, int] = {}
    tag_counts: dict[str, int] = {}
    tls_error_counts: dict[str, int] = {}
    status_counts: dict[str, int] = {}
    alive_probe_attempted_count = 0
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        if (asset.get("metadata") or {}).get("alive_probe_attempted"):
            alive_probe_attempted_count += 1
        source = str(asset.get("source") or "unknown")
        source_counts[source] = source_counts.get(source, 0) + 1
        tls_error = asset.get("tls_error") or (asset.get("metadata") or {}).get("tls_error") or "normal"
        tls_error_counts[str(tls_error)] = tls_error_counts.get(str(tls_error), 0) + 1
        status_code = (asset.get("metadata") or {}).get("status_code")
        if status_code not in (None, ""):
            status_key = str(status_code)
            status_counts[status_key] = status_counts.get(status_key, 0) + 1
        for tag in asset.get("tags") or []:
            tag_key = str(tag)
            tag_counts[tag_key] = tag_counts.get(tag_key, 0) + 1
    return {
        "schema_version": data.get("schema_version"),
        "target": data.get("target"),
        "mode": data.get("mode"),
        "created_at": data.get("created_at"),
        "updated_at": data.get("updated_at"),
        "summary": data.get("summary") or {},
        "strategy_summary": data.get("strategy_summary") or {},
        "verification_summary": data.get("verification_summary") or (data.get("summary") or {}).get("verification_summary") or {},
        "tls_summary": data.get("tls_summary") or (data.get("summary") or {}).get("tls_summary") or {},
        "asset_count": len(assets),
        "error_count": len(errors),
        "alive_probe_attempted_count": alive_probe_attempted_count,
        "source_counts": dict(sorted(source_counts.items())),
        "status_counts": dict(sorted(status_counts.items())),
        "tls_error_counts": dict(sorted(tls_error_counts.items())),
        "important_tag_counts": {key: tag_counts[key] for key in sorted(tag_counts) if key in {"WAF", "待验证", "噪音资产", "证书不匹配", "证书过期", "自签名", "SSO", "VPN"}},
        "paths": data.get("paths") or {},
    }


def _slice_items(
    data: dict[str, Any],
    field: str,
    offset: int,
    limit: int,
    compact: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    items = data.get(field) or []
    return _paginate(field, items, offset, limit, compact=compact)


def _paginate(
    field: str,
    items: list[Any],
    offset: int,
    limit: int,
    compact: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    page = items[offset : offset + limit]
    if compact:
        page = [compact(item) if isinstance(item, dict) else item for item in page]
    return {
        field: page,
        "pagination": {
            "offset": offset,
            "limit": limit,
            "returned": len(page),
            "total": len(items),
            "has_more": offset + len(page) < len(items),
            "next_offset": offset + len(page) if offset + len(page) < len(items) else None,
        },
    }


def _compact_asset(asset: dict[str, Any]) -> dict[str, Any]:
    metadata = asset.get("metadata") or {}
    raw = asset.get("raw") or {}
    merged_sources = raw.get("merged_sources") or []
    return {
        "asset": asset.get("asset"),
        "asset_type": asset.get("asset_type"),
        "source": asset.get("source"),
        "verified_by": sorted({asset.get("source"), *[item.get("source") for item in merged_sources if isinstance(item, dict)]} - {None, ""}),
        "confidence": asset.get("confidence"),
        "tags": asset.get("tags") or [],
        "tls_error": asset.get("tls_error") or metadata.get("tls_error"),
        "status_code": metadata.get("status_code"),
        "title": metadata.get("title"),
        "reachability": metadata.get("reachability"),
        "waf_detected": metadata.get("waf_detected"),
        "waf_vendor": metadata.get("waf_vendor"),
        "alive_probe_attempted": metadata.get("alive_probe_attempted"),
        "alive_probe_targets": metadata.get("alive_probe_targets") or [],
        "cdn_bypass": metadata.get("cdn_bypass"),
        "resolved_domains": metadata.get("resolved_domains") or [],
        "real_ips": metadata.get("real_ips") or [],
    }


def _call_with_heartbeat(func: Any, progress: Progress, label: str, *args: Any, **kwargs: Any) -> Any:
    result: dict[str, Any] = {}
    error: list[BaseException] = []

    def _runner() -> None:
        try:
            result["value"] = func(*args, **kwargs)
        except BaseException as exc:  # noqa: BLE001
            error.append(exc)

    worker = threading.Thread(target=_runner, daemon=True)
    worker.start()
    started = time.monotonic()
    last_tick = 0
    while worker.is_alive():
        elapsed = int(time.monotonic() - started)
        if elapsed == 0 or elapsed - last_tick >= 10:
            _progress(progress, f"{label}，已运行 {elapsed}s")
            last_tick = elapsed
        worker.join(timeout=1)
    if error:
        raise error[0]
    _progress(progress, f"{label}完成，总耗时 {int(time.monotonic() - started)}s")
    return result.get("value")


def _progress(progress: Progress, message: str) -> None:
    if progress:
        progress(message)


def _display_path(path: str | Path) -> str:
    candidate = Path(path)
    try:
        return candidate.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return candidate.as_posix()


def _sanitize_environment(summary: dict[str, Any]) -> dict[str, Any]:
    allowed = {
        "created_at",
        "platform",
        "platform_release",
        "python_version",
        "venv",
        "httpx_installed",
        "httpx_cli_available",
        "cdncheck_cli_available",
        "dnsx_cli_available",
        "output_writable",
        "fofa_configured",
        "quake_configured",
        "zerozone_configured",
        "hunter_configured",
        "validation",
    }
    return {key: value for key, value in summary.items() if key in allowed}


def _project_path(path: str | None) -> Path:
    if not path:
        raise ValueError("path is required")
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    candidate = candidate.resolve()
    if not candidate.exists():
        raise FileNotFoundError("path does not exist")
    return candidate


def _readable_path(path: str) -> Path:
    candidate = _project_path(path)
    roots = [
        PROJECT_ROOT / "output" / "collect_agent",
        PROJECT_ROOT / "output" / "strategy_agent",
        PROJECT_ROOT / "strategies",
        PROJECT_ROOT / "examples",
        PROJECT_ROOT / "profiles",
    ]
    if candidate.name.lower() == ".env":
        raise ValueError("refuse to read .env")
    if not any(_is_relative_to(candidate, root.resolve()) for root in roots):
        raise ValueError("path is outside collect_agent readable directories")
    return candidate


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False
