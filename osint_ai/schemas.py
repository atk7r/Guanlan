"""统一数据模型和策略校验。

所有 collector 进入调度前都使用 `CollectionTask` 描述任务，所有结果都用
`Asset` 描述资产。本模块同时维护禁止出现在 strategy 中的字段集合，防止
外部 AI 生成的策略越过安全边界。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Literal, Optional


AssetType = Literal["domain", "ip", "url", "service", "unknown"]
Priority = Literal["low", "medium", "high"]
TLSError = Literal["san_mismatch", "expired", "self_signed", "protocol_error"]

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

SOURCE_CONFIDENCE: Dict[str, float] = {
    "alive_probe": 0.95,
    "dns": 0.85,
    "real_ip": 0.78,
    "cert": 0.75,
    "quake": 0.60,
    "fofa": 0.68,
    "zerozone": 0.66,
    "hunter": 0.66,
    "github": 0.6,
    "unknown": 0.5,
}


def source_confidence_for(source: str) -> float:
    """返回不同数据来源的基础可信度。"""
    return SOURCE_CONFIDENCE.get(source, SOURCE_CONFIDENCE["unknown"])


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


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

    def fingerprint(self) -> str:
        """生成任务指纹，用于 TaskQueue 去重和策略审计。"""
        target_part = self.target or ",".join(sorted(self.targets))
        base = {
            "collector": self.collector.strip().lower(),
            "query": (self.query or "").strip(),
            "target": target_part.strip(),
        }
        raw = json.dumps(base, ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CollectionTask":
        """从原始 strategy task 字典构建标准任务对象。"""
        return cls(
            collector=str(data.get("collector", "")).strip(),
            query=data.get("query"),
            target=data.get("target"),
            targets=list(data.get("targets") or []),
            size=int(data.get("size", 100)),
            start=int(data.get("start", 0)),
            priority=data.get("priority", "medium"),
            retry=int(data["retry"]) if data.get("retry") is not None else None,
            backoff=float(data["backoff"]) if data.get("backoff") is not None else None,
        )

    def to_dict(self) -> Dict[str, Any]:
        """导出可 JSON 序列化的任务字典。"""
        data = asdict(self)
        data["task_fingerprint"] = self.fingerprint()
        return data


@dataclass
class Asset:
    """统一资产对象，承载采集结果、可信度、标签和增量时间。"""

    asset: str
    asset_type: AssetType
    source: str
    raw: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    confidence: float = 0.5
    source_confidence: float = 0.5
    tls_error: Optional[TLSError] = None
    first_seen: str = field(default_factory=utc_now_iso)
    last_seen: str = field(default_factory=utc_now_iso)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def normalized_key(self) -> str:
        return f"{self.asset_type}:{self.asset.strip().lower()}"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["tags"] = sorted(set(self.tags))
        data["confidence"] = max(0.0, min(1.0, float(self.confidence)))
        data["source_confidence"] = max(0.0, min(1.0, float(self.source_confidence)))
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Asset":
        return cls(
            asset=str(data.get("asset", "")).strip(),
            asset_type=data.get("asset_type", "unknown"),
            source=str(data.get("source", "unknown")),
            raw=dict(data.get("raw") or {}),
            tags=list(data.get("tags") or []),
            confidence=float(data.get("confidence", 0.5)),
            source_confidence=float(data.get("source_confidence", data.get("metadata", {}).get("source_confidence", 0.5))),
            tls_error=data.get("tls_error") or data.get("metadata", {}).get("tls_error"),
            first_seen=str(data.get("first_seen") or utc_now_iso()),
            last_seen=str(data.get("last_seen") or utc_now_iso()),
            metadata=dict(data.get("metadata") or {}),
        )


def dedupe_assets(items: Iterable[Asset]) -> List[Asset]:
    """按资产主键去重，并合并来源、标签和增量时间字段。"""
    merged: Dict[str, Asset] = {}
    for item in items:
        if not item.asset:
            continue
        key = item.normalized_key()
        if key not in merged:
            merged[key] = item
            continue
        existing = merged[key]
        existing.tags = sorted(set(existing.tags) | set(item.tags))
        existing.confidence = max(existing.confidence, item.confidence)
        existing.source_confidence = max(existing.source_confidence, item.source_confidence)
        existing.tls_error = existing.tls_error or item.tls_error
        existing.first_seen = min(existing.first_seen, item.first_seen)
        existing.last_seen = max(existing.last_seen, item.last_seen)
        existing.metadata.update({k: v for k, v in item.metadata.items() if v not in (None, "", [], {})})
        existing.raw.setdefault("merged_sources", [])
        existing.raw["merged_sources"].append({"source": item.source, "raw": item.raw})
    return sorted(merged.values(), key=lambda x: (x.asset_type, x.asset))


def merge_incremental_assets(existing: Iterable[Asset], incoming: Iterable[Asset]) -> List[Asset]:
    return dedupe_assets([*existing, *incoming])


TASK_JSON_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "OSINT AI Collection Task",
    "type": "object",
    "required": ["collector"],
    "properties": {
        "collector": {"type": "string", "enum": ["quake", "fofa", "zerozone", "hunter", "dns", "alive_probe", "real_ip"]},
        "query": {"type": "string"},
        "query_type": {"type": "string"},
        "target": {"type": "string"},
        "targets": {"type": "array", "items": {"type": "string"}},
        "size": {"type": "integer", "minimum": 1, "maximum": 10000},
        "start": {"type": "integer", "minimum": 0},
        "priority": {"type": "string", "enum": ["low", "medium", "high"]},
        "retry": {"type": "integer", "minimum": 0, "maximum": 10},
        "backoff": {"type": "number", "minimum": 0},
    },
}


def validate_task_dict(data: Dict[str, Any]) -> List[str]:
    """校验单个任务字典，返回错误列表；危险字段会立即抛出异常。"""
    for field_name in data:
        if str(field_name).lower() in FORBIDDEN_TASK_FIELDS:
            raise ValueError(f"forbidden task field: {field_name}")
    errors: List[str] = []
    collector = data.get("collector")
    allowed = set(TASK_JSON_SCHEMA["properties"]["collector"]["enum"])
    if collector not in allowed:
        errors.append(f"collector must be one of {sorted(allowed)}")
    if collector in {"quake", "fofa", "zerozone", "hunter"} and not data.get("query"):
        errors.append(f"{collector} task requires query")
    if collector in {"dns", "real_ip"} and not data.get("target"):
        errors.append(f"{collector} task requires target")
    if collector == "alive_probe" and not data.get("targets"):
        errors.append("alive_probe task requires targets")
    if "size" in data:
        try:
            size = int(data["size"])
            if size < 1 or size > 10000:
                errors.append("size must be between 1 and 10000")
        except (TypeError, ValueError):
            errors.append("size must be an integer")
    if "timeout" in data:
        errors.append("timeout option is not supported; collectors use internal defaults")
    if "retry" in data and data["retry"] is not None:
        try:
            retry = int(data["retry"])
            if retry < 0 or retry > 10:
                errors.append("retry must be between 0 and 10")
        except (TypeError, ValueError):
            errors.append("retry must be an integer")
    if "backoff" in data and data["backoff"] is not None:
        try:
            if float(data["backoff"]) < 0:
                errors.append("backoff must be non-negative")
        except (TypeError, ValueError):
            errors.append("backoff must be numeric")
    priority = data.get("priority", "medium")
    if priority not in {"low", "medium", "high"}:
        errors.append("priority must be low, medium, or high")
    return errors


def validate_tasks(tasks: Iterable[Dict[str, Any]]) -> List[str]:
    """批量校验任务；调用方应在有错误时停止执行。"""
    errors: List[str] = []
    for index, task in enumerate(tasks):
        for error in validate_task_dict(task):
            errors.append(f"tasks[{index}]: {error}")
    return errors


ASSET_JSON_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "OSINT AI Asset",
    "type": "object",
    "required": [
        "asset",
        "asset_type",
        "source",
        "raw",
        "tags",
        "confidence",
        "source_confidence",
        "tls_error",
        "first_seen",
        "last_seen",
        "metadata",
    ],
    "properties": {
        "asset": {"type": "string"},
        "asset_type": {"type": "string", "enum": ["domain", "ip", "url", "service", "unknown"]},
        "source": {"type": "string"},
        "raw": {"type": "object"},
        "tags": {"type": "array", "items": {"type": "string"}},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "source_confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "tls_error": {"type": ["string", "null"], "enum": ["san_mismatch", "expired", "self_signed", "protocol_error", None]},
        "first_seen": {"type": "string"},
        "last_seen": {"type": "string"},
        "metadata": {"type": "object"},
    },
}
