"""Schemas for strategy learning."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal


Collector = Literal["fofa", "quake"]
Effect = Literal["positive", "neutral", "negative"]


@dataclass(frozen=True)
class LearningConfig:
    high_value_keywords: tuple[str, ...] = ()
    pattern_markers: tuple[str, ...] = ()
    keyword_candidates: tuple[str, ...] = ()
    default_pattern: str = "general_domain_scope"
    source: str = "ai_skill"
    max_learned_keywords: int = 20

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "LearningConfig":
        payload = data or {}
        return cls(
            high_value_keywords=_tuple_from_value(payload.get("high_value_keywords")),
            pattern_markers=_tuple_from_value(payload.get("pattern_markers")),
            keyword_candidates=_tuple_from_value(payload.get("keyword_candidates")),
            default_pattern=str(payload.get("default_pattern") or "general_domain_scope"),
            source=str(payload.get("source") or "ai_skill"),
            max_learned_keywords=max(1, min(int(payload.get("max_learned_keywords") or 20), 50)),
        )


@dataclass
class QueryMetric:
    target: str
    collector: Collector
    query: str
    hits: int = 0
    probe_attempted: int = 0
    probe_alive: int = 0
    confirmed: int = 0
    pending: int = 0
    low_quality: int = 0
    waf: int = 0
    tls_error: int = 0
    high_value: int = 0
    learned_keywords: dict[str, int] = field(default_factory=dict)
    learned_query_terms: dict[str, dict[str, int]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class StrategyLesson:
    target: str
    target_type: str
    region: str | None
    collector: Collector
    pattern: str
    effect: Effect
    score: float
    confidence: float
    metrics: QueryMetric
    lesson: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["metrics"] = self.metrics.to_dict()
        return data


def _tuple_from_value(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple, set)):
        return tuple(str(item) for item in value if str(item).strip())
    return ()
