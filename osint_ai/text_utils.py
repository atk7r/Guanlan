"""文本清洗工具。

采集结果经常混合 UTF-8、GBK/GB18030、HTML Entity 和乱码。本模块集中处理
标题、Server、banner、组织名称等展示字段，避免报告里出现不可读文本。
"""

from __future__ import annotations

import html
import re
from typing import Any


CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
WHITESPACE_RE = re.compile(r"\s+")


def fix_mojibake(text: str) -> str:
    """尝试修复常见 UTF-8/latin1/GBK 误解码造成的 mojibake。"""
    if not text:
        return ""
    candidates = [text]
    for source_encoding in ("latin1", "cp1252"):
        for target_encoding in ("utf-8", "gb18030"):
            try:
                candidates.append(text.encode(source_encoding).decode(target_encoding))
            except (UnicodeEncodeError, UnicodeDecodeError):
                continue
    try:
        candidates.append(text.encode("gb18030").decode("utf-8"))
    except (UnicodeEncodeError, UnicodeDecodeError):
        try:
            candidates.append(text.encode("gb18030", errors="ignore").decode("utf-8", errors="ignore"))
        except (UnicodeEncodeError, UnicodeDecodeError):
            pass
    fixed = min(candidates, key=_badness)
    return _known_repairs(fixed)


def decode_html_entities(text: str) -> str:
    """递归解码 HTML Entity，例如 `&#x66A8;`。"""
    if not text:
        return ""
    previous = text
    for _ in range(3):
        current = html.unescape(previous)
        if current == previous:
            return current
        previous = current
    return previous


def clean_text(value: Any) -> str:
    """统一文本清洗入口：解实体、修乱码、去控制字符并压缩空白。"""
    if value is None:
        return ""
    text = str(value)
    text = decode_html_entities(text)
    text = fix_mojibake(text)
    text = CONTROL_RE.sub("", text)
    text = text.replace("\ufffd", "")
    text = WHITESPACE_RE.sub(" ", text)
    return text.strip()


def clean_value(value: Any) -> Any:
    """递归清洗 dict/list/string，保留数字、布尔值等原始类型。"""
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, list):
        return [clean_value(item) for item in value]
    if isinstance(value, dict):
        return {key: clean_value(child) for key, child in value.items()}
    return value


def decode_bytes(data: bytes, declared_encoding: str | None = None) -> str:
    """按声明编码和常见中文编码依次尝试解码响应体。"""
    encodings = [declared_encoding, "utf-8", "gb18030", "gbk", "big5", "latin1"]
    for encoding in encodings:
        if not encoding:
            continue
        try:
            return data.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return ""


def _badness(text: str) -> int:
    """粗略估计文本乱码程度，分数越高越可能不可读。"""
    markers = ("å", "ä", "æ", "ç", "é", "è", "ð", "\ufffd", "&#x", "瀹", "獙", "璁", "绠")
    score = sum(text.count(marker) * 5 for marker in markers)
    score += sum(1 for char in text if ord(char) < 32 and char not in "\t\n\r")
    score += sum(3 for char in text if "\ue000" <= char <= "\uf8ff")
    return score


def _known_repairs(text: str) -> str:
    """少量项目内已知乱码样本的确定性修复表。"""
    repairs = {
        "实验室与设备管处": "实验室与设备管理处",
    }
    for broken, fixed in repairs.items():
        text = text.replace(broken, fixed)
    return text
