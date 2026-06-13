"""Local strategy schemas for the standalone strategy agent."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional


Priority = Literal["low", "medium", "high"]

FORBIDDEN_TASK_FIELDS = {
    "command",
    "shell",
    "headers",
    "token",
    "api_key",
    "key",
    "cookie",
    "cookies",
    "env",
    "password",
    "secret",
    "authorization",
    "x-quaketoken",
    "x-quake-token",
}

ALLOWED_COLLECTORS = {"quake", "fofa", "zerozone", "hunter"}


@dataclass
class CollectionTask:
    collector: str
    query: Optional[str] = None
    target: Optional[str] = None
    targets: List[str] = field(default_factory=list)
    size: int = 100
    start: int = 0
    priority: Priority = "medium"
    retry: Optional[int] = None
    backoff: Optional[float] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CollectionTask":
        return cls(
            collector=str(data.get("collector") or ""),
            query=data.get("query"),
            target=data.get("target"),
            targets=list(data.get("targets") or []),
            size=int(data.get("size", 100)),
            start=int(data.get("start", 0)),
            priority=data.get("priority", "medium"),
            retry=data.get("retry"),
            backoff=data.get("backoff"),
        )

    def fingerprint(self) -> str:
        target_part = self.target or ",".join(sorted(self.targets))
        base = {
            "collector": self.collector.strip().lower(),
            "query": (self.query or "").strip(),
            "target": target_part.strip(),
        }
        raw = json.dumps(base, ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_tasks(tasks: List[Dict[str, Any]]) -> List[str]:
    errors: List[str] = []
    for index, task in enumerate(tasks):
        if not isinstance(task, dict):
            errors.append(f"tasks[{index}] must be object")
            continue
        try:
            _validate_task(task)
        except ValueError as exc:
            errors.append(f"tasks[{index}]: {exc}")
    return errors


def _validate_task(task: Dict[str, Any]) -> None:
    for field_name in task:
        if str(field_name).lower() in FORBIDDEN_TASK_FIELDS:
            raise ValueError(f"forbidden task field: {field_name}")
    collector = task.get("collector")
    if collector not in ALLOWED_COLLECTORS:
        raise ValueError(f"collector must be one of {sorted(ALLOWED_COLLECTORS)}")
    if collector in {"quake", "fofa", "zerozone", "hunter"} and not task.get("query"):
        raise ValueError(f"{collector} task requires query")
    if "size" in task:
        size = int(task["size"])
        if size < 1 or size > 10000:
            raise ValueError("size must be between 1 and 10000")
    if task.get("priority") and task["priority"] not in {"low", "medium", "high"}:
        raise ValueError("priority must be low, medium or high")
