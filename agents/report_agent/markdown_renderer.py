"""Markdown rendering facade."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from osint_ai.ai.report_writer import write_markdown_report
from osint_ai.error_log import ErrorRecord
from osint_ai.schemas import Asset


def render_markdown(payload: dict[str, Any], output_path: str | Path) -> Path:
    """把 collect_result payload 渲染成正式 Markdown 报告。"""
    assets = [Asset.from_dict(item) for item in payload.get("assets", []) if isinstance(item, dict)]
    strategy_summary = payload.get("strategy_summary") if isinstance(payload.get("strategy_summary"), dict) else {}
    errors = [
        ErrorRecord(
            collector=str(item.get("collector", "")),
            task=str(item.get("task", "")),
            error_type=str(item.get("error_type", "")),
            message=str(item.get("message", "")),
            suggestion=str(item.get("suggestion", "")),
            status=str(item.get("status", "failed")),
        )
        for item in payload.get("errors", [])
        if isinstance(item, dict)
    ]
    return write_markdown_report(
        assets,
        str(output_path),
        target=str(payload.get("target") or ""),
        tasks=[],
        errors=errors,
        strategy_path=str(strategy_summary.get("strategy_path") or ""),
    )
