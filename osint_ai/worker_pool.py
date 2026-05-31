"""异步 WorkerPool。

WorkerPool 负责并发调度、按 collector 施加并发上限、失败不中断队列、
批量清洗并流式写入结果。它不实现采集细节，只调用 Dispatcher。
"""

from __future__ import annotations

import asyncio
import importlib.util
import logging
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Protocol

from osint_ai.ai.semantic_cleaner import clean_assets
from osint_ai.collectors.fofa import is_fofa_configured
from osint_ai.collectors.hunter import HUNTER_KEY_HINT, is_hunter_configured
from osint_ai.collectors.quake import is_quake_configured
from osint_ai.collectors.zerozone import is_zerozone_configured
from osint_ai.config import Settings
from osint_ai.error_log import ErrorRecorder
from osint_ai.rate_limiter import RateLimiter
from osint_ai.schemas import Asset, CollectionTask
from osint_ai.task_queue import TaskQueue


logger = logging.getLogger(__name__)
DispatchFn = Callable[[Dict[str, Any], RateLimiter], Awaitable[List[Asset]]]


class AssetWriter(Protocol):
    async def write_assets(self, assets: list[Asset]) -> None:
        """Write a cleaned batch of assets."""


@dataclass
class ExecutionSummary:
    """一次执行的任务统计信息。"""

    success_tasks: int = 0
    failed_tasks: int = 0
    skipped_tasks: int = 0
    total_tasks: int = 0


class WorkerPool:
    """按 collector 并发限制执行任务的异步 worker 池。"""

    def __init__(
        self,
        settings: Settings,
        dispatch: DispatchFn,
        writer: AssetWriter | None = None,
        errors: ErrorRecorder | None = None,
    ) -> None:
        self.settings = settings
        self.dispatch = dispatch
        self.writer = writer
        self.errors = errors or ErrorRecorder()
        self.summary = ExecutionSummary()
        self.rate_limiter = RateLimiter(intervals=settings.rate_limits)
        self.semaphores = {
            name: asyncio.Semaphore(limit)
            for name, limit in settings.concurrency_limits.items()
            if name != "ai_cleaner"
        }
        self.cleaner_batch_size = settings.concurrency_limits.get("ai_cleaner", settings.probe_workers)
        self._cleaner_lock = asyncio.Lock()
        self._cleaner_buffer: List[Asset] = []

    async def run(self, tasks: Iterable[Dict[str, Any]]) -> ExecutionSummary:
        """装载任务、创建协程并等待全部任务完成。"""
        queue = TaskQueue()
        for task in tasks:
            try:
                queue.push(task)
            except ValueError as exc:
                logger.warning("非法任务已跳过：%s", exc.__class__.__name__)
                self.summary.skipped_tasks += 1

        self.summary.total_tasks = len(queue)
        pending = [asyncio.create_task(self._run_one(task_data)) for task_data in queue]
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        await self.flush()
        return self.summary

    async def _run_one(self, task_data: Dict[str, Any]) -> None:
        """执行单个任务，负责跳过判断、异常捕获和结果缓冲。"""
        task = CollectionTask.from_dict(task_data)
        skip_reason = self._skip_reason(task.collector)
        if skip_reason:
            message, suggestion = skip_reason
            self.errors.add(task.collector, task_data, "Skipped", message, suggestion, status="skipped")
            self.summary.skipped_tasks += 1
            logger.info("%s", message)
            return

        semaphore = self.semaphores.get(task.collector, asyncio.Semaphore(self.settings.probe_workers))
        async with semaphore:
            try:
                assets = await self.dispatch(task_data, self.rate_limiter)
            except Exception as exc:  # noqa: BLE001
                logger.warning("采集器 %s 执行失败：%s", task.collector, exc.__class__.__name__)
                self.errors.add(
                    task.collector,
                    task_data,
                    exc.__class__.__name__,
                    _error_message(task.collector),
                    _error_suggestion(task.collector),
                    status="failed",
                )
                self.summary.failed_tasks += 1
                return
        self.summary.success_tasks += 1
        await self._buffer_clean_and_write(assets)

    async def _buffer_clean_and_write(self, assets: List[Asset]) -> None:
        """把资产放入清洗缓冲区，达到批量大小后写入存储。"""
        if not assets:
            return
        async with self._cleaner_lock:
            self._cleaner_buffer.extend(assets)
            while len(self._cleaner_buffer) >= self.cleaner_batch_size:
                batch = self._cleaner_buffer[: self.cleaner_batch_size]
                del self._cleaner_buffer[: self.cleaner_batch_size]
                await self._write_cleaned(batch)

    async def _write_cleaned(self, assets: List[Asset]) -> None:
        cleaned = clean_assets(assets)
        if self.writer:
            await self.writer.write_assets(cleaned)

    async def flush(self) -> None:
        """清空剩余缓冲区，确保最后一批资产也被写入。"""
        async with self._cleaner_lock:
            if self._cleaner_buffer:
                batch = self._cleaner_buffer[:]
                self._cleaner_buffer.clear()
                await self._write_cleaned(batch)

    def _skip_reason(self, collector: str) -> tuple[str, str] | None:
        if collector == "quake" and not is_quake_configured():
            return ("Quake 未配置 QUAKE_TOKEN，已跳过 Quake 查询", "在本机环境变量中配置 QUAKE_TOKEN 后重试")
        if collector == "fofa" and not is_fofa_configured():
            return ("FOFA 未配置 FOFA_EMAIL 或 FOFA_KEY，已跳过 FOFA 查询", "在本机环境变量中配置 FOFA_EMAIL 和 FOFA_KEY 后重试")
        if collector == "zerozone" and not is_zerozone_configured():
            return ("0.zone 未配置 ZEROZONE_KEY_ID，已跳过零零信安查询", "在本机环境变量中配置 ZEROZONE_KEY_ID 后重试")
        if collector == "hunter" and not is_hunter_configured():
            return (
                f"奇安信鹰图 / Hunter 未配置 {HUNTER_KEY_HINT}，已跳过 Hunter 查询",
                f"在本机环境变量中配置 {HUNTER_KEY_HINT} 任一变量后重试",
            )
        if collector in {"quake", "fofa", "zerozone", "hunter", "alive_probe"} and importlib.util.find_spec("httpx") is None:
            return ("未安装 httpx，已跳过异步 HTTP 采集任务", "运行 pip install -r requirements.txt 后重试")
        return None


def _error_message(collector: str) -> str:
    if collector == "quake":
        return "Quake 查询失败，可能是网络、额度或查询语法问题"
    if collector == "fofa":
        return "FOFA 查询失败，可能是网络、额度或查询语法问题"
    if collector == "zerozone":
        return "0.zone 查询失败，可能是网络、额度或查询语法问题"
    if collector == "hunter":
        return "奇安信鹰图 / Hunter 查询失败，可能是网络、额度、代理或查询语法问题"
    if collector == "alive_probe":
        return "存活探测失败，可能是网络、目标不可达或 TLS 问题"
    if collector == "dns":
        return "DNS 解析失败，可能是域名不存在或网络 DNS 不可用"
    if collector == "real_ip":
        return "Real IP 辅助分析失败，可能是 DNS、证书或 MX 查询异常"
    return "任务执行失败"


def _error_suggestion(collector: str) -> str:
    if collector == "quake":
        return "检查 QUAKE_TOKEN、网络连接和 query 语法"
    if collector == "fofa":
        return "检查 FOFA_EMAIL、FOFA_KEY、网络连接和 query 语法"
    if collector == "zerozone":
        return "检查 ZEROZONE_KEY_ID、网络连接和 query 语法"
    if collector == "hunter":
        return f"检查 {HUNTER_KEY_HINT}、Hunter 代理配置、网络连接和 query 语法"
    if collector == "alive_probe":
        return "检查目标 URL、网络连接和超时设置"
    if collector == "dns":
        return "检查目标域名和本机 DNS 配置"
    if collector == "real_ip":
        return "检查目标域名、历史 DNS 输入和网络连接"
    return "检查任务参数和运行环境"
