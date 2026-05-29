"""Schemas for strategy memory storage and retrieval."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from agents.strategy_memory_agent.taxonomy import normalize_target_category


Collector = Literal["fofa", "quake"]
Effect = Literal["positive", "neutral", "negative"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class LessonRecord:
    target: str
    target_type: str
    target_category: str
    region: str | None
    collector: Collector
    pattern: str
    effect: Effect
    score: float
    confidence: float
    metrics: dict[str, Any]
    lesson: str
    created_at: str = field(default_factory=utc_now_iso)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LessonRecord":
        if not isinstance(data, dict):
            raise ValueError("lesson must be an object")
        return cls(
            target=str(data.get("target") or ""),
            target_type=str(data.get("target_type") or "unknown"),
            target_category=normalize_target_category(
                target_type=str(data.get("target_type") or "unknown"),
                target_category=str(data.get("target_category") or data.get("category") or ""),
            ),
            region=data.get("region"),
            collector=data.get("collector", "fofa"),
            pattern=str(data.get("pattern") or "general_domain_scope"),
            effect=data.get("effect", "neutral"),
            score=float(data.get("score", 0.0)),
            confidence=float(data.get("confidence", 0.5)),
            metrics=dict(data.get("metrics") or {}),
            lesson=str(data.get("lesson") or ""),
            created_at=str(data.get("created_at") or data.get("remembered_at") or utc_now_iso()),
        )

    def validate(self) -> None:
        if not self.target:
            raise ValueError("lesson.target is required")
        if self.target_type == "unknown":
            raise ValueError("lesson.target_type is required")
        if not self.lesson:
            raise ValueError("lesson.lesson is required")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
