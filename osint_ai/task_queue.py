"""任务队列。

提供优先级排序和指纹去重。队列只接受已经能通过 schema 校验的任务，
这样 WorkerPool 拿到的都是结构明确、可调度的任务。
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Set, Tuple

from osint_ai.schemas import CollectionTask, validate_task_dict


PRIORITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class TaskQueue:
    """带优先级和任务指纹去重的轻量队列。"""

    _heap: List[Tuple[int, int, CollectionTask, Dict[str, Any]]] = field(default_factory=list)
    _seen: Set[str] = field(default_factory=set)
    _counter: int = 0

    def push(self, task_data: Dict[str, Any]) -> bool:
        """压入任务；重复任务返回 False，非法任务抛出 ValueError。"""
        errors = validate_task_dict(task_data)
        if errors:
            raise ValueError("; ".join(errors))
        task = CollectionTask.from_dict(task_data)
        fingerprint = task.fingerprint()
        if fingerprint in self._seen:
            return False
        self._seen.add(fingerprint)
        priority = PRIORITY_ORDER.get(task.priority, PRIORITY_ORDER["medium"])
        heapq.heappush(self._heap, (priority, self._counter, task, dict(task_data)))
        self._counter += 1
        return True

    def extend(self, tasks: Iterable[Dict[str, Any]]) -> int:
        """批量压入任务，返回实际新增数量。"""
        added = 0
        for task in tasks:
            if self.push(task):
                added += 1
        return added

    def pop(self) -> Dict[str, Any]:
        """弹出优先级最高的任务，并补充 task_fingerprint 字段。"""
        task, task_data = heapq.heappop(self._heap)[2:]
        enriched = dict(task_data)
        enriched.setdefault("task_fingerprint", task.fingerprint())
        return enriched

    def __len__(self) -> int:
        return len(self._heap)

    def __iter__(self) -> Iterator[Dict[str, Any]]:
        while self._heap:
            yield self.pop()
