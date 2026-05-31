"""批量目标导入与执行。"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agents.collect_agent.input.file_loader import load_input_file
from agents.collect_agent.input.target_parser import parse_targets
from agents.collect_agent.workflow import run_collect_workflow


SCHEMA_VERSION = "1.0"
PROJECT_ROOT = Path(__file__).resolve().parents[3]


def load_targets_from_file(path: str | Path, batch_id: str, mode: str, all_sheets: bool = False) -> tuple[list[dict[str, Any]], Path, Path]:
    """读取输入文件并写出 targets.json。"""
    source_path = Path(path)
    records = load_input_file(source_path, all_sheets=all_sheets)
    targets = parse_targets(records)
    batch_dir = PROJECT_ROOT / "output" / "collect_agent" / "batch"
    batch_dir.mkdir(parents=True, exist_ok=True)
    targets_path = batch_dir / f"{batch_id}_targets.json"
    payload = {
        "schema_version": SCHEMA_VERSION,
        "created_at": _utc_now(),
        "batch_id": batch_id,
        "source_file": source_path.as_posix(),
        "mode": mode,
        "targets": targets,
    }
    targets_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return targets, batch_dir, targets_path


def run_batch(args: argparse.Namespace, mode: str, environment_summary: dict[str, Any]) -> dict[str, Any]:
    """批量执行 collect_agent workflow，单目标失败不影响后续目标。"""
    batch_id = _make_batch_id(Path(args.input_file).stem)
    targets, batch_dir, targets_path = load_targets_from_file(args.input_file, batch_id, mode, all_sheets=False)
    errors: list[dict[str, Any]] = []
    success = 0
    failed = 0
    skipped = 0
    runs: list[dict[str, Any]] = []

    for item in targets:
        target = item.get("normalized_target")
        if not target:
            skipped += 1
            continue
        child_args = argparse.Namespace(**vars(args))
        child_args.target = target
        # 无显式 strategy 时，采集 workflow 会按 target_type 读 strategies/<种类>.json。
        if not getattr(child_args, "target_type", None):
            child_args.target_type = item.get("target_type") or None
        try:
            result = run_collect_workflow(child_args, mode, environment_summary)
            runs.append({"target": target, "target_type": child_args.target_type, "mode": mode, "status": (result.get("summary") or {}).get("status", "ok"), "paths": result.get("paths", {})})
            success += 1
        except Exception as exc:  # noqa: BLE001
            failed += 1
            errors.append({"target": target, "error_type": exc.__class__.__name__, "message": "目标执行失败，已继续后续目标"})

    summary = {
        "schema_version": SCHEMA_VERSION,
        "created_at": _utc_now(),
        "batch_id": batch_id,
        "mode": mode,
        "total_targets": len(targets),
        "success_targets": success,
        "failed_targets": failed,
        "skipped_targets": skipped,
        "runs": runs,
    }
    summary_path = batch_dir / f"{batch_id}_summary.json"
    errors_path = batch_dir / f"{batch_id}_errors.json"
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    errors_path.write_text(json.dumps(errors, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary | {
        "batch_dir": batch_dir.as_posix(),
        "paths": {
            "targets": targets_path.as_posix(),
            "summary": summary_path.as_posix(),
            "errors": errors_path.as_posix(),
        },
    }


def _make_batch_id(prefix: str) -> str:
    safe = "".join(char if char.isalnum() or char in {"-", "_"} else "_" for char in prefix).strip("_") or "batch"
    return f"{safe}_{datetime.now().strftime('%Y-%m-%d_%H%M%S')}"


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
