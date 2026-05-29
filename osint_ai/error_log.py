"""结构化错误日志。

所有 task 的失败或跳过原因都进入 `errors.json`，同时对任务摘要做字段级
脱敏，保证报告和日志可以交给第三方审计而不暴露本地敏感配置。
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

from osint_ai.schemas import FORBIDDEN_TASK_FIELDS


@dataclass
class ErrorRecord:
    """单条错误或跳过记录。"""

    collector: str
    task: str
    error_type: str
    message: str
    suggestion: str
    status: str = "failed"


class ErrorRecorder:
    """采集过程中的错误聚合器。"""

    def __init__(self) -> None:
        self.records: list[ErrorRecord] = []

    def add(self, collector: str, task: dict[str, Any], error_type: str, message: str, suggestion: str, status: str = "failed") -> None:
        """新增一条记录；task 会先经过 sanitize_task_summary。"""
        self.records.append(
            ErrorRecord(
                collector=collector,
                task=json.dumps(sanitize_task_summary(task), ensure_ascii=False, sort_keys=True),
                error_type=error_type,
                message=message,
                suggestion=suggestion,
                status=status,
            )
        )

    def save(self, path: str | Path) -> Path:
        """将错误列表保存为 UTF-8 JSON 文件。"""
        output_path = Path(path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps([asdict(item) for item in self.records], ensure_ascii=False, indent=2), encoding="utf-8")
        return output_path

    @property
    def failed_count(self) -> int:
        return sum(1 for item in self.records if item.status == "failed")

    @property
    def skipped_count(self) -> int:
        return sum(1 for item in self.records if item.status == "skipped")


def save_error_records(records: Iterable[ErrorRecord], path: str | Path) -> Path:
    """直接保存外部传入的错误记录。"""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps([asdict(item) for item in records], ensure_ascii=False, indent=2), encoding="utf-8")
    return output_path


def sanitize_task_summary(task: dict[str, Any]) -> dict[str, Any]:
    """生成可写入日志的任务摘要，遇到危险字段只保留字段名。"""
    safe: dict[str, Any] = {}
    for key, value in task.items():
        key_text = str(key)
        if key_text.lower() in FORBIDDEN_TASK_FIELDS:
            safe[key_text] = "[REDACTED]"
            continue
        if isinstance(value, dict):
            safe[key_text] = sanitize_task_summary(value)
        elif isinstance(value, list):
            safe[key_text] = ["[REDACTED]" if isinstance(item, dict) else item for item in value]
        else:
            safe[key_text] = value
    return safe
