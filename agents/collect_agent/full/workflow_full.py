"""Full collect workflow.

full mode writes the main JSON consumed by report_agent.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from agents.collect_agent.asset_verification import query_tasks_only, verify_assets_async
from osint_ai.ai.semantic_cleaner import clean_assets
from osint_ai.collectors.dnsx import dnsx_available, resolve_dns
from osint_ai.normalizers.bridge import normalize_legacy_assets
from osint_ai.normalizers.cluster import cluster_assets
from osint_ai.normalizers.wildcard import collapse_wildcards, merge_wildcard_clusters, prune_wildcard_noise
from osint_ai.normalizers.vpn_fold import fold_vpn_tunnels
from osint_ai.normalizers.zz_bridge import cross_reference_zerozone, split_org_scope_for_probe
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

logger = logging.getLogger(__name__)


def _probe_assets_all(normalized_assets: list[Asset], max_assets: int) -> list[Asset]:
    """探活前不再按字母序静默截断，所有唯一资产都进探活（每个资产都测试到）。

    `max_assets` 降级为可观测告警阈值：资产数超过它只告警、不丢资产，避免字母序靠后的
    高价值资产（vpn/www/zs 等）在探活前被砍掉。泛解析噪音已由 prune_wildcard_noise 在
    上游剪除，此处不需要再用截断兜底防爆。
    """
    if max_assets and len(normalized_assets) > max_assets:
        logger.warning(
            "归一资产 %d 超过 max_assets %d：已全部进入探活（不再字母序截断）；如需限制请收紧策略而非依赖截断",
            len(normalized_assets),
            max_assets,
        )
    return normalized_assets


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
    settings = Settings.from_mode(mode)
    errors = ErrorRecorder()

    # --- 零阶段：分离组织关联型查询，不与 domain/cert scope 主采集混池 ---
    # ZeroZone(威胁情报) 整体分离；FOFA/Quake/Hunter 的纯 org/icp scope 查询也分离（易带回旁站）。
    zz_tasks = [t for t in query_tasks if str(t.get("collector") or "").lower() == "zerozone"]
    non_zz_tasks = [t for t in query_tasks if str(t.get("collector") or "").lower() != "zerozone"]
    org_tasks = [t for t in non_zz_tasks if _is_org_scope_query(t.get("query"))]
    primary_tasks = [t for t in non_zz_tasks if not _is_org_scope_query(t.get("query"))]

    target_org = getattr(args, "target_org", None) or getattr(args, "organization", None)

    # --- 第一阶段：FOFA/Quake/Hunter 主采集（domain/cert/title 等强 scope）---
    primary_writer = MemoryResultWriter()
    primary_summary = asyncio.run(
        _dispatch_query_phases(primary_tasks, settings=settings, writer=primary_writer, errors=errors)
    )
    normalized_assets = normalize_legacy_assets(primary_writer.assets)
    wildcard_resolver = (lambda hosts: resolve_dns(hosts, timeout=settings.timeout)) if dnsx_available() else None
    normalized_assets, pre_pruned = prune_wildcard_noise(
        normalized_assets, target, roots=roots, resolve_fn=wildcard_resolver
    )

    # --- 组织 scope 查询：探活前分流。likely_target/org_match/supplementary 并入主探活
    #     （每个真实资产都测试到），仅 cross_org_candidate 隔离不探活（防旁站污染主池）---
    org_scope_candidates: List[Dict[str, Any]] = []
    org_keep: List[Asset] = []
    org_success = org_failed = org_skipped = 0
    if org_tasks:
        org_writer = MemoryResultWriter()
        org_summary = asyncio.run(
            _dispatch_query_phases(org_tasks, settings=settings, writer=org_writer, errors=errors)
        )
        org_success, org_failed, org_skipped = (
            org_summary.success_tasks, org_summary.failed_tasks, org_summary.skipped_tasks
        )
        if org_writer.assets:
            org_normalized = normalize_legacy_assets(org_writer.assets)
            org_keep, org_scope_candidates = split_org_scope_for_probe(
                org_normalized, normalized_assets, target=target, target_org=target_org
            )
            # org 并入资产同样过探活前泛解析剪枝（防 org= 偶发带回的合成噪音子域进探活）
            if org_keep:
                org_keep, org_pre_pruned = prune_wildcard_noise(
                    org_keep, target, roots=roots, resolve_fn=wildcard_resolver
                )
                pre_pruned = merge_wildcard_clusters(pre_pruned, org_pre_pruned)

    # 探活：主采集 + org 非旁站资产（每个唯一资产都进探活验证）
    probe_input = normalize_legacy_assets([*normalized_assets, *org_keep]) if org_keep else normalized_assets
    probe_assets = _probe_assets_all(probe_input, settings.max_assets)
    verification_assets, verification_summary = asyncio.run(verify_assets_async(probe_assets, settings))

    current_assets: List[Asset] = clean_assets(normalize_legacy_assets([*probe_assets, *verification_assets]))
    # 泛解析塌缩:把通配噪音子域收敛成代表 + 簇明细(dnsx 可用走主动探测，否则按占比被动判定)
    current_assets, wildcard_clusters = collapse_wildcards(
        current_assets, target, roots=roots, resolve_fn=wildcard_resolver, pre_pruned=pre_pruned
    )
    # VPN/零信任网关反代隧道折叠:同 vpn 后缀 + 同网关 IP 聚集的隧道子域收敛为「网关 + N 条隧道」
    current_assets, vpn_clusters = fold_vpn_tunnels(current_assets, target, roots=roots)
    normalized_list = normalize_legacy_assets(current_assets)

    # --- 第二阶段：ZeroZone 威胁情报（独立处理，不混入主资产池）---
    zerozone_candidates: List[Dict[str, Any]] = []
    zz_success = zz_failed = zz_skipped = 0
    if zz_tasks:
        zz_writer = MemoryResultWriter()
        zz_summary = asyncio.run(
            _dispatch_query_phases(zz_tasks, settings=settings, writer=zz_writer, errors=errors)
        )
        zz_success = zz_summary.success_tasks
        zz_failed = zz_summary.failed_tasks
        zz_skipped = zz_summary.skipped_tasks
        if zz_writer.assets:
            zz_normalized = normalize_legacy_assets(zz_writer.assets)
            zerozone_candidates = cross_reference_zerozone(
                zz_normalized,
                current_assets,
                target=target,
                target_org=target_org,
            )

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
        "vpn_clusters": vpn_clusters,
        "zerozone_candidates": zerozone_candidates,
        "org_scope_candidates": org_scope_candidates,
        "errors": [record.__dict__ for record in errors.records],
        "summary": {
            "status": "ok",
            "task_count": len(tasks),
            "query_task_count": len(query_tasks),
            "asset_count": len(current_assets),
            "error_count": errors.failed_count,
            "skipped_count": errors.skipped_count,
            "success_tasks": primary_summary.success_tasks + zz_success + org_success,
            "failed_tasks": primary_summary.failed_tasks + zz_failed + org_failed,
            "skipped_tasks": primary_summary.skipped_tasks + zz_skipped + org_skipped,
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
    """归一 + 按 canonical_key 合并，返回全部唯一资产（不再按字母序截断）。

    探活前不丢资产：每个唯一资产都进探活。`max_assets` 仅作告警阈值，超限只告警不截断，
    避免字母序靠后的高价值资产被砍。full workflow 已内联此逻辑（见 _probe_assets_all）。
    """
    return _probe_assets_all(normalize_legacy_assets(assets), max_assets)


# 组织字段（org/icp/company/as_org），命中其一即为组织关联线索
_ORG_FIELD_RE = re.compile(r"\b(org|icp|company|as_org)\s*[:=]=?", re.IGNORECASE)
# 强 scope 字段（domain/host/cert/ip），含其一说明查询已被目标域/证书/IP 约束，不算纯组织 scope
_SCOPE_FIELD_RE = re.compile(r"\b(domain|host|cert|ip)\s*[:=]=?", re.IGNORECASE)


def _is_org_scope_query(query: object) -> bool:
    """判定是否为「纯组织 scope 查询」：含 org/icp/company 字段且无 domain/host/cert/ip 约束。

    纯组织 scope（如 FOFA `org="成都理工大学"`）靠组织名召回，易带回旁站，需分离交叉验证；
    `domain="x" && org="y"` 这类有强 scope 约束的组合查询是安全的，留在主采集。
    """
    text = str(query or "")
    return bool(_ORG_FIELD_RE.search(text)) and not _SCOPE_FIELD_RE.search(text)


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
