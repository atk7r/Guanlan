"""report_agent 专属 MCP 工具。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agents.report_agent.report_writer import generate_report_from_collect_result


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORT_ROOT = PROJECT_ROOT / "output" / "report_agent"
COLLECT_ROOT = PROJECT_ROOT / "output" / "collect_agent"


def generate_report(input_path: str) -> dict[str, Any]:
    """读取 collect_agent 主 JSON 并生成 report.md 或 dev_summary。"""
    path = _collect_result_path(input_path)
    return generate_report_from_collect_result(path)


def list_reports(limit: int = 20) -> dict[str, Any]:
    """列出 report_agent 生成的 Markdown 报告。"""
    base = REPORT_ROOT / "reports"
    if not base.exists():
        return {"reports": []}
    files = sorted(base.rglob("*.md"), key=lambda p: p.stat().st_mtime, reverse=True)[: max(1, min(int(limit), 100))]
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
    if not candidate.is_file() or candidate.suffix.lower() not in {".md", ".json"}:
        raise ValueError("path must be a report_agent .md or .json file")
    if not _is_relative_to(candidate, REPORT_ROOT.resolve()):
        raise ValueError("path must be under output/report_agent")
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
