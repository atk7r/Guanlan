"""Workflow 结束清理。

只清理临时文件、缓存文件和空目录，明确保留历史运行、latest 输出、已审查
策略和日志目录。可通过 `python -m osint_ai.cleanup` 单独运行。
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
KEEP_DIRS = {
    (ROOT / "output" / "runs").resolve(),
    (ROOT / "output" / "targets").resolve(),
    (ROOT / "strategies" / "reviewed").resolve(),
    (ROOT / "output" / "logs").resolve(),
}
SKIP_DIR_NAMES = {"Lib", "Scripts", "Include", ".venv", "venv", "env", ".git", ".idea"}
DELETE_FILE_SUFFIXES = (".pyc", ".tmp", ".cache", ".review.tmp.json", ".merge.tmp.json")
DELETE_DIR_NAMES = {"tmp", "cache", "__pycache__"}


def cleanup_project() -> dict[str, Any]:
    """清理项目临时文件并返回统计信息。"""
    deleted_files = 0
    deleted_dirs = 0
    kept_runs = _count_run_dirs()

    for path in sorted(ROOT.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if _is_protected(path) or _is_skipped(path):
            continue
        if path.is_file() and path.name not in _protected_file_names() and path.name.endswith(DELETE_FILE_SUFFIXES):
            try:
                path.unlink()
                deleted_files += 1
            except OSError:
                continue
        elif path.is_dir() and path.name in DELETE_DIR_NAMES:
            try:
                shutil.rmtree(path)
                deleted_dirs += 1
            except OSError:
                continue

    for path in sorted(ROOT.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if _is_protected(path) or _is_skipped(path) or not path.is_dir():
            continue
        try:
            if not any(path.iterdir()):
                path.rmdir()
                deleted_dirs += 1
        except OSError:
            continue

    return {"deleted_files": deleted_files, "deleted_dirs": deleted_dirs, "kept_runs": kept_runs}


def main() -> int:
    """命令行入口，输出中文 JSON 统计。"""
    result = cleanup_project()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _protected_file_names() -> set[str]:
    return {"report.md", "assets.json", "runtime_check.json", "summary.json"}


def _is_protected(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return True
    for keep in KEEP_DIRS:
        if resolved == keep or keep in resolved.parents:
            return True
    return False


def _is_skipped(path: Path) -> bool:
    return any(part in SKIP_DIR_NAMES for part in path.parts)


def _count_run_dirs() -> int:
    runs = ROOT / "output" / "runs"
    if not runs.exists():
        return 0
    return sum(1 for path in runs.glob("*/*") if path.is_dir())


if __name__ == "__main__":
    raise SystemExit(main())
