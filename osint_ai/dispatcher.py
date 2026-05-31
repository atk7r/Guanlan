"""任务分发层。

Dispatcher 根据 `collector` 字段调用对应采集器，并在返回前统一补充来源
可信度、清洗 metadata、执行去重。它是 TaskQueue/WorkerPool 与具体
collector 之间的边界层。
"""

from __future__ import annotations

import logging
import asyncio
from typing import Any, Dict, Iterable, List

from osint_ai.collectors.alive_probe import alive_probe, async_alive_probe
from osint_ai.collectors.dns import dns_lookup
from osint_ai.collectors.fofa import async_fofa_search, fofa_search
from osint_ai.collectors.hunter import async_hunter_search, hunter_search
from osint_ai.collectors.quake import async_quake_search, quake_search
from osint_ai.collectors.real_ip import analyze_real_ip, import_historical_dns
from osint_ai.collectors.zerozone import async_zerozone_search, zerozone_search
from osint_ai.config import Settings
from osint_ai.rate_limiter import RateLimiter, retry_async
from osint_ai.schemas import Asset, CollectionTask, dedupe_assets, source_confidence_for
from osint_ai.error_log import ErrorRecorder
from osint_ai.task_queue import TaskQueue
from osint_ai.worker_pool import AssetWriter, WorkerPool
from osint_ai.text_utils import clean_value


logger = logging.getLogger(__name__)


def _apply_source_confidence(assets: Iterable[Asset]) -> List[Asset]:
    """给资产补充来源可信度，并把原始 confidence 与来源权重合并。"""
    normalized: List[Asset] = []
    for asset in assets:
        asset.source_confidence = source_confidence_for(asset.source)
        asset.metadata = clean_value(asset.metadata or {})
        asset.metadata["source_confidence"] = asset.source_confidence
        asset.confidence = max(0.0, min(1.0, (asset.confidence + asset.source_confidence) / 2))
        normalized.append(asset)
    return normalized


def dispatch_task(
    task_data: Dict[str, Any],
    settings: Settings | None = None,
    rate_limiter: RateLimiter | None = None,
) -> List[Asset]:
    """同步分发单个任务，主要用于兼容和简单测试。"""
    settings = settings or Settings.from_env()
    task = CollectionTask.from_dict(task_data)
    if rate_limiter:
        rate_limiter.wait(task.collector)
    assets: List[Asset]
    if task.collector == "quake":
        if not task.query:
            return []
        assets = quake_search(task.query, size=task.size, start=task.start, settings=settings)
    elif task.collector == "fofa":
        if not task.query:
            return []
        assets = fofa_search(task.query, size=task.size, settings=settings)
    elif task.collector == "zerozone":
        if not task.query:
            return []
        assets = zerozone_search(
            task.query,
            query_type=str(task_data.get("query_type") or "site"),
            size=task.size,
            page=int(task_data.get("page") or task.start or 1),
            settings=settings,
        )
    elif task.collector == "hunter":
        if not task.query:
            return []
        assets = hunter_search(
            task.query,
            size=task.size,
            page=int(task_data.get("page") or task.start or 1),
            start_time=task_data.get("start_time"),
            end_time=task_data.get("end_time"),
            settings=settings,
        )
    elif task.collector == "dns":
        if not task.target:
            return []
        assets = dns_lookup(task.target, timeout=settings.timeout)
    elif task.collector == "alive_probe":
        assets = alive_probe(task.targets, settings=settings)
    elif task.collector == "real_ip":
        if not task.target:
            return []
        historical_path = task_data.get("historical_dns_path")
        historical_dns = import_historical_dns(str(historical_path)) if historical_path else []
        cert_sans = task_data.get("cert_sans") or []
        assets = analyze_real_ip(task.target, historical_dns=historical_dns, cert_sans=cert_sans, timeout=settings.timeout)
    else:
        logger.warning("Unknown collector: %s", task.collector)
        return []
    return _apply_source_confidence(assets)


def dispatch_tasks(tasks: Iterable[Dict[str, Any]], settings: Settings | None = None) -> List[Asset]:
    """同步分发一批任务，并在内存中汇总结果。"""
    settings = settings or Settings.from_env()
    queue = TaskQueue()
    rate_limiter = RateLimiter(intervals=settings.rate_limits)
    assets: List[Asset] = []
    for task in tasks:
        try:
            queue.push(task)
        except ValueError as exc:
            logger.warning("Invalid task skipped: %s", exc.__class__.__name__)
    for task_data in queue:
        task = CollectionTask.from_dict(task_data)
        try:
            assets.extend(dispatch_task(task_data, settings=settings, rate_limiter=rate_limiter))
        except Exception as exc:
            logger.warning("Collector %s failed: %s", task.collector, exc.__class__.__name__)
    return dedupe_assets(assets)


async def async_dispatch_task(
    task_data: Dict[str, Any],
    settings: Settings | None = None,
    rate_limiter: RateLimiter | None = None,
) -> List[Asset]:
    """异步分发单个任务，供 WorkerPool 并发执行。"""
    settings = settings or Settings.from_env()
    task = CollectionTask.from_dict(task_data)
    if rate_limiter:
        await rate_limiter.async_wait(task.collector)
    retry = task.retry if task.retry is not None else settings.default_retries
    backoff = task.backoff if task.backoff is not None else settings.default_backoff

    if task.collector == "quake":
        assets = await async_quake_search(task.query or "", size=task.size, start=task.start, settings=settings, timeout=settings.timeout, retry=retry, backoff=backoff)
    elif task.collector == "fofa":
        assets = await async_fofa_search(task.query or "", size=task.size, settings=settings, timeout=settings.timeout, retry=retry, backoff=backoff)
    elif task.collector == "zerozone":
        assets = await async_zerozone_search(
            task.query or "",
            query_type=str(task_data.get("query_type") or "site"),
            size=task.size,
            page=int(task_data.get("page") or task.start or 1),
            settings=settings,
            timeout=settings.timeout,
            retry=retry,
            backoff=backoff,
        )
    elif task.collector == "hunter":
        assets = await async_hunter_search(
            task.query or "",
            size=task.size,
            page=int(task_data.get("page") or task.start or 1),
            start_time=task_data.get("start_time"),
            end_time=task_data.get("end_time"),
            settings=settings,
            timeout=settings.timeout,
            retry=retry,
            backoff=backoff,
        )
    elif task.collector == "dns":
        async def _dns() -> List[Asset]:
            return await asyncio.wait_for(asyncio.to_thread(dns_lookup, task.target or "", settings.timeout), timeout=settings.timeout)

        assets = await retry_async(_dns, retry, backoff)
    elif task.collector == "alive_probe":
        assets = await async_alive_probe(task.targets, settings=settings, timeout=settings.timeout, retry=retry, backoff=backoff)
    elif task.collector == "real_ip":
        historical_path = task_data.get("historical_dns_path")
        historical_dns = import_historical_dns(str(historical_path)) if historical_path else []
        cert_sans = task_data.get("cert_sans") or []
        async def _real_ip() -> List[Asset]:
            return await asyncio.wait_for(
                asyncio.to_thread(
                    analyze_real_ip,
                    task.target or "",
                    historical_dns=historical_dns,
                    cert_sans=cert_sans,
                    timeout=settings.timeout,
                ),
                timeout=settings.timeout,
            )

        assets = await retry_async(_real_ip, retry, backoff)
    else:
        logger.warning("Unknown collector: %s", task.collector)
        return []
    return _apply_source_confidence(assets)


async def async_dispatch_tasks(
    tasks: Iterable[Dict[str, Any]],
    settings: Settings | None = None,
    writer: AssetWriter | None = None,
    errors: ErrorRecorder | None = None,
):
    """异步执行任务集合；结果通过 writer 流式落盘。"""
    settings = settings or Settings.from_env()

    async def _dispatch(task_data: Dict[str, Any], rate_limiter: RateLimiter) -> List[Asset]:
        return await async_dispatch_task(task_data, settings=settings, rate_limiter=rate_limiter)

    pool = WorkerPool(settings=settings, dispatch=_dispatch, writer=writer, errors=errors)
    return await pool.run(tasks)
