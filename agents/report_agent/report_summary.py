"""Report summary helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


SCHEMA_VERSION = "1.0"


def build_summary(payload: dict[str, Any], report_path: str | None = None) -> dict[str, Any]:
    """从 collect_agent 输出构造 report summary。"""
    now = _utc_now()
    collect_summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
    return {
        "schema_version": SCHEMA_VERSION,
        "created_at": now,
        "updated_at": now,
        "target": payload.get("target"),
        "run_id": payload.get("run_id"),
        "mode": payload.get("mode"),
        "asset_count": payload.get("asset_count", collect_summary.get("asset_count", 0)),
        "error_count": payload.get("error_count", collect_summary.get("error_count", 0)),
        "skipped_count": payload.get("skipped_count", collect_summary.get("skipped_count", 0)),
        "report_path": report_path,
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
