"""Local strategy schemas for the standalone strategy agent."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional


Priority = Literal["low", "medium", "high"]
HintType = Literal["boost", "supplement", "downweight", "caution"]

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

ALLOWED_COLLECTORS = {"quake", "fofa", "zerozone", "hunter", "dns", "alive_probe", "real_ip"}
HINT_COLLECTORS = {"quake", "fofa", "zerozone", "hunter"}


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


@dataclass(frozen=True)
class StrategyHint:
    type: HintType
    collector: Optional[str] = None
    pattern: Optional[str] = None
    query: Optional[str] = None
    query_template: Optional[str] = None
    reason: str = ""
    weight: float = 0.5
    source_lessons: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "StrategyHint":
        hint_type = str(data.get("type") or "caution")
        if hint_type not in {"boost", "supplement", "downweight", "caution"}:
            raise ValueError("hint.type must be boost, supplement, downweight or caution")
        collector = data.get("collector")
        if collector is not None and collector not in HINT_COLLECTORS:
            raise ValueError("hint.collector must be fofa, quake, zerozone or hunter")
        return cls(
            type=hint_type,
            collector=collector,
            pattern=data.get("pattern"),
            query=data.get("query"),
            query_template=data.get("query_template"),
            reason=str(data.get("reason") or ""),
            weight=max(0.0, min(1.0, float(data.get("weight", 0.5)))),
            source_lessons=[str(item) for item in data.get("source_lessons") or []],
        )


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
    if collector in {"dns", "real_ip"} and not task.get("target"):
        raise ValueError(f"{collector} task requires target")
    if collector == "alive_probe" and not (task.get("target") or task.get("targets")):
        raise ValueError("alive_probe task requires target or targets")
    if "size" in task:
        size = int(task["size"])
        if size < 1 or size > 10000:
            raise ValueError("size must be between 1 and 10000")
    if task.get("priority") and task["priority"] not in {"low", "medium", "high"}:
        raise ValueError("priority must be low, medium or high")
