"""限速与重试工具。

第三方接口和高并发探测都通过这里控制节奏，避免无限并发造成请求失败
或触发对方限速。
"""

from __future__ import annotations

import threading
import asyncio
import time
from dataclasses import dataclass, field
from typing import Dict


@dataclass
class RateLimiter:
    """按 collector 名称维持最小请求间隔的限速器。"""

    default_interval: float = 0.0
    intervals: Dict[str, float] = field(default_factory=dict)
    _last_seen: Dict[str, float] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _async_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def wait(self, key: str) -> None:
        """同步限速等待。"""
        interval = self.intervals.get(key, self.default_interval)
        if interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            last = self._last_seen.get(key, 0.0)
            delay = interval - (now - last)
            if delay > 0:
                time.sleep(delay)
            self._last_seen[key] = time.monotonic()

    async def async_wait(self, key: str) -> None:
        """异步限速等待，供 asyncio worker 使用。"""
        interval = self.intervals.get(key, self.default_interval)
        if interval <= 0:
            return
        async with self._async_lock:
            now = time.monotonic()
            last = self._last_seen.get(key, 0.0)
            delay = interval - (now - last)
            if delay > 0:
                await asyncio.sleep(delay)
            self._last_seen[key] = time.monotonic()


async def retry_async(operation, retries: int, backoff: float):  # type: ignore[no-untyped-def]
    """以指数退避执行异步操作，最终仍失败则抛出最后一次异常。"""
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        try:
            return await operation()
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            if attempt >= retries:
                raise
            await asyncio.sleep(backoff * (2**attempt))
    if last_exc:
        raise last_exc
    return None
