"""Report Agent writer.

report_agent 只读取 collect_agent 输出 JSON，不调用 collector，不执行 strategy，
也不读取任何 Secret。
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from agents.report_agent.markdown_renderer import render_markdown
from agents.report_agent.report_summary import build_summary


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORT_ROOT = PROJECT_ROOT / "output" / "report_agent"


def generate_report_from_collect_result(input_path: str | Path) -> dict[str, Any]:
    """根据 collect_result/dev_result 生成报告或 dev_summary。"""
    payload = _read_json(input_path)
    target = str(payload.get("target") or "unknown")
    run_id = str(payload.get("run_id") or Path(input_path).stem)
    mode = str(payload.get("mode") or "")

    if mode == "dev":
        output_dir = REPORT_ROOT / "reports" / target / run_id
        summary_path = output_dir / "dev_summary.json"
        summary = build_summary(payload, report_path=None) | {"dev_summary": "dev mode 不生成正式 Markdown report"}
        _write_json(summary_path, summary)
        return summary | {"paths": {"dev_summary": summary_path.as_posix()}}

    output_dir = REPORT_ROOT / "reports" / target / run_id
    report_path = render_markdown(payload, output_dir / "report.md")
    summary = build_summary(payload, report_path=report_path.as_posix())
    summary_path = _write_json(output_dir / "summary.json", summary)
    latest_md, latest_json = _update_latest(target, report_path, input_path)
    return summary | {
        "paths": {
            "report": report_path.as_posix(),
            "summary": summary_path.as_posix(),
            "latest_md": latest_md.as_posix(),
            "latest_json": latest_json.as_posix(),
        }
    }


def _read_json(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("report_agent input must be a JSON object")
    return data


def _write_json(path: str | Path, payload: dict[str, Any]) -> Path:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return output_path


def _update_latest(target: str, report_path: str | Path, collect_result_path: str | Path) -> tuple[Path, Path]:
    latest_dir = REPORT_ROOT / "latest" / target
    latest_dir.mkdir(parents=True, exist_ok=True)
    latest_md = latest_dir / "latest.md"
    latest_json = latest_dir / "latest.json"
    shutil.copyfile(report_path, latest_md)
    shutil.copyfile(collect_result_path, latest_json)
    return latest_md, latest_json
