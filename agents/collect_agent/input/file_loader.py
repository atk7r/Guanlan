"""本地目标文件读取。

只读取本地 txt/md/csv/xlsx/xls/json 内容，不执行宏、VBA、外部链接、
公式或 shell 命令。
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any


TEXT_SUFFIXES = {".txt", ".md"}
TABLE_SUFFIXES = {".csv", ".xlsx", ".xls"}


def load_input_file(path: str | Path, all_sheets: bool = False) -> list[dict[str, Any]]:
    """读取输入文件并返回文本记录列表。"""
    input_path = Path(path)
    suffix = input_path.suffix.lower()
    if suffix in TEXT_SUFFIXES:
        return _load_text(input_path)
    if suffix == ".csv":
        return _load_csv(input_path)
    if suffix in {".xlsx", ".xls"}:
        return _load_excel(input_path, all_sheets=all_sheets)
    if suffix == ".json":
        return _load_json(input_path)
    raise ValueError(f"不支持的输入文件类型：{suffix}")


def _load_text(path: Path) -> list[dict[str, Any]]:
    text = _read_text_auto(path)
    return [{"source_type": "text", "row": index + 1, "text": line} for index, line in enumerate(text.splitlines()) if line.strip()]


def _load_csv(path: Path) -> list[dict[str, Any]]:
    text = _read_text_auto(path)
    rows: list[dict[str, Any]] = []
    reader = csv.reader(text.splitlines())
    for row_index, row in enumerate(reader, start=1):
        joined = " ".join(str(cell).strip() for cell in row if str(cell).strip())
        if joined:
            rows.append({"source_type": "csv", "row": row_index, "text": joined, "cells": row})
    return rows


def _load_excel(path: Path, all_sheets: bool = False) -> list[dict[str, Any]]:
    try:
        import pandas as pd  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ValueError("读取 Excel 需要安装 pandas 和 openpyxl") from exc

    sheet_name: int | None = None if all_sheets else 0
    try:
        data = pd.read_excel(path, sheet_name=sheet_name, dtype=str, engine=None)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"Excel 读取失败：{exc.__class__.__name__}") from exc

    frames = data if isinstance(data, dict) else {"Sheet1": data}
    rows: list[dict[str, Any]] = []
    for sheet, frame in frames.items():
        for row_index, row in frame.fillna("").iterrows():
            cells = [str(value).strip() for value in row.tolist() if str(value).strip()]
            if cells:
                rows.append({"source_type": "excel", "sheet": str(sheet), "row": int(row_index) + 1, "text": " ".join(cells), "cells": cells})
    return rows


def _load_json(path: Path) -> list[dict[str, Any]]:
    data = json.loads(_read_text_auto(path))
    values = _flatten_json(data)
    return [{"source_type": "json", "row": index + 1, "text": value} for index, value in enumerate(values) if value.strip()]


def _flatten_json(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (int, float)):
        return [str(value)]
    if isinstance(value, list):
        result: list[str] = []
        for item in value:
            result.extend(_flatten_json(item))
        return result
    if isinstance(value, dict):
        result: list[str] = []
        for child in value.values():
            result.extend(_flatten_json(child))
        return result
    return []


def _read_text_auto(path: Path) -> str:
    data = path.read_bytes()
    for encoding in ("utf-8-sig", "utf-8", "gb18030", "gbk", "big5"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    try:
        import chardet  # type: ignore[import-not-found]

        detected = chardet.detect(data)
        encoding = detected.get("encoding")
        if encoding:
            return data.decode(str(encoding))
    except Exception:  # noqa: BLE001
        pass
    return data.decode("utf-8", errors="ignore")

