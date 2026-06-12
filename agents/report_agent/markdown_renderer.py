"""Markdown rendering facade."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from osint_ai.ai.report_writer import write_markdown_report
from osint_ai.error_log import ErrorRecord
from osint_ai.normalizers.bridge import assets_for_report
from osint_ai.schemas import Asset


def render_markdown(
    payload: dict[str, Any],
    output_path: str | Path,
    classification: dict[str, Any] | None = None,
    classification_path: str | Path | None = None,
) -> Path:
    """把 collect_result payload 渲染成正式 Markdown 报告。"""
    # 新 collect JSON 从 assets 实时重算 normalized（去重+全字段+可达性），旧 JSON 回退 assets
    assets = assets_for_report(payload)
    strategy_summary = payload.get("strategy_summary") if isinstance(payload.get("strategy_summary"), dict) else {}
    summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
    verification_summary = payload.get("verification_summary") if isinstance(payload.get("verification_summary"), dict) else summary.get("verification_summary")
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
        summary=summary,
        verification_summary=verification_summary if isinstance(verification_summary, dict) else None,
        source_counts=summary.get("source_counts") if isinstance(summary.get("source_counts"), dict) else None,
        classification=classification,
        classification_path=classification_path,
        wildcard_clusters=payload.get("wildcard_clusters") if isinstance(payload.get("wildcard_clusters"), list) else None,
        zerozone_candidates=payload.get("zerozone_candidates") if isinstance(payload.get("zerozone_candidates"), list) else None,
        vpn_clusters=payload.get("vpn_clusters") if isinstance(payload.get("vpn_clusters"), list) else None,
        org_scope_candidates=payload.get("org_scope_candidates") if isinstance(payload.get("org_scope_candidates"), list) else None,
    )
