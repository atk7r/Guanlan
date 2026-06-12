"""report_agent 专属 MCP 工具。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agents.report_agent.report_writer import generate_report_from_collect_result, target_output_dir
from osint_ai.ai.ai_output_validation import validate_asset_classification, validate_recon


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORT_ROOT = PROJECT_ROOT / "output" / "report_agent"
COLLECT_ROOT = PROJECT_ROOT / "output" / "collect_agent"


def generate_report(input_path: str, classification_path: str | None = None) -> dict[str, Any]:
    """读取 collect_agent 主 JSON 并生成 report.md 或 dev_summary。"""
    path = _collect_result_path(input_path)
    classification = _classification_path(classification_path) if classification_path else None
    return generate_report_from_collect_result(path, classification_path=classification)


def validate_asset_classification_object(classification: dict[str, Any]) -> dict[str, Any]:
    """确定性校验 asset_classification skill 输出，供 agent 自检。"""
    errors = validate_asset_classification(classification)
    return {"valid": not errors, "errors": errors}


def validate_recon_object(recon: dict[str, Any]) -> dict[str, Any]:
    """确定性校验 recon.json（AI 可读测绘结果）结构，供 AI 渗透 agent 读取前自检。"""
    errors = validate_recon(recon)
    return {"valid": not errors, "errors": errors}


def save_asset_classification(target: str, classification: dict[str, Any], run_id: str | None = None) -> dict[str, Any]:
    """校验并保存 AI 资产语义分类 JSON 到 output/report_agent/<target>/classification.json（覆盖，不留历史）。"""
    errors = validate_asset_classification(classification)
    if errors:
        return {"valid": False, "errors": errors}
    target_name = target or classification.get("target") or "unknown"
    path = target_output_dir(target_name) / "classification.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(classification, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"valid": True, "errors": [], "path": path.as_posix()}


def list_reports(limit: int = 20) -> dict[str, Any]:
    """列出 report_agent 生成的 Markdown / HTML 报告。"""
    base = REPORT_ROOT
    if not base.exists():
        return {"reports": []}
    files = sorted(
        [*base.rglob("*.md"), *base.rglob("*.html")],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )[: max(1, min(int(limit), 100))]
    return {"reports": [{"path": p.as_posix(), "size": p.stat().st_size, "modified_at": int(p.stat().st_mtime)} for p in files]}


def read_report(path: str) -> dict[str, str]:
    """读取 report_agent 输出的 Markdown 或 summary JSON。"""
    report_path = _report_path(path)
    if report_path.suffix.lower() == ".json":
        return {"path": report_path.as_posix(), "text": json.dumps(json.loads(report_path.read_text(encoding="utf-8")), ensure_ascii=False, indent=2)}
    return {"path": report_path.as_posix(), "text": report_path.read_text(encoding="utf-8")}


def _collect_result_path(path: str) -> Path:
    candidate = _resolve(path)
    if not candidate.is_file() or candidate.suffix.lower() != ".json":
        raise ValueError("input_path must be a collect_agent JSON file")
    if not _is_relative_to(candidate, COLLECT_ROOT.resolve()):
        raise ValueError("input_path must be under output/collect_agent")
    return candidate


def _report_path(path: str) -> Path:
    candidate = _resolve(path)
    if not candidate.is_file() or candidate.suffix.lower() not in {".md", ".json", ".html"}:
        raise ValueError("path must be a report_agent .md, .html or .json file")
    if not _is_relative_to(candidate, REPORT_ROOT.resolve()):
        raise ValueError("path must be under output/report_agent")
    return candidate


def _classification_path(path: str) -> Path:
    candidate = _resolve(path)
    if not candidate.is_file() or candidate.suffix.lower() != ".json":
        raise ValueError("classification_path must be a JSON file")
    if not _is_relative_to(candidate, REPORT_ROOT.resolve()):
        raise ValueError("classification_path must be under output/report_agent")
    return candidate


def _resolve(path: str) -> Path:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    candidate = candidate.resolve()
    if not candidate.exists():
        raise FileNotFoundError("path does not exist")
    return candidate


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False
