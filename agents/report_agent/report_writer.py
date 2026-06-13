"""Report Agent writer.

report_agent 只读取 collect_agent 输出 JSON，不调用 collector，不执行 strategy，
也不读取任何 Secret。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agents.report_agent.asset_map_renderer import render_asset_map_html
from agents.report_agent.markdown_renderer import render_markdown
from agents.report_agent.report_summary import build_summary
from osint_ai.ai.recon import build_recon
from osint_ai.ai.report_writer import CODE_VERSION


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORT_ROOT = PROJECT_ROOT / "output" / "report_agent"


def target_output_dir(target: str) -> Path:
    """同一目标的所有报告产物收敛到 output/report_agent/<target>/，不再分 reports/latest/run_id 子层。"""
    return REPORT_ROOT / _safe_target(target)


def generate_report_from_collect_result(input_path: str | Path, classification_path: str | Path | None = None) -> dict[str, Any]:
    """根据 collect_result/dev_result 生成报告或 dev_summary。"""
    payload = _read_json(input_path)
    target = str(payload.get("target") or "unknown")
    mode = str(payload.get("mode") or "")
    output_dir = target_output_dir(target)

    if mode == "dev":
        summary_path = output_dir / "dev_summary.json"
        summary = build_summary(payload, report_path=None) | {"dev_summary": "dev mode 不生成正式 Markdown report"}
        _write_json(summary_path, summary)
        return summary | {"paths": {"dev_summary": summary_path.as_posix()}}

    report_path = render_markdown(payload, output_dir / "report.md", classification_path=classification_path)
    asset_map_path = render_asset_map_html(payload, output_dir / "asset_map.html", classification_path=classification_path)
    summary = build_summary(payload, report_path=report_path.as_posix())
    summary_path = _write_json(output_dir / "summary.json", summary)
    # AI 可读测绘结果（攻击面清单）：供已授权 AI 渗透 agent 读取规划，纯确定性、不含 exploit
    recon_path = _write_json(output_dir / "recon.json", build_recon(payload, classification_path=classification_path))
    return summary | {
        "code_version": CODE_VERSION,
        "paths": {
            "report": report_path.as_posix(),
            "asset_map": asset_map_path.as_posix(),
            "summary": summary_path.as_posix(),
            "recon": recon_path.as_posix(),
        },
    }


def _safe_target(value: object) -> str:
    text = str(value or "unknown").strip().lower().replace("\\", "_").replace("/", "_")
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in text) or "unknown"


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
