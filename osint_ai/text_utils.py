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


# HTTP 错误页/跳转页标题：探测/情报源即便返回 2xx/3xx，页面实为错误页（403/404/5xx 网关或
# 服务错误）或纯跳转页（301/302 的占位标题）。判“已确认可达”时一律视为无意义标题——以探测看到
# 的实际内容为准，避免 200+错误页、302 代理跳转页被误判可达（如 VPN 隧道子域返回“302 Found”）。
_MEANINGLESS_TITLE_EXACT = {
    "403 forbidden",
    "404 not found",
    "forbidden",
    "not found",
    "error",
    "301 moved permanently",
    "302 found",
    "moved permanently",
    "found",
    "303 see other",
    "307 temporary redirect",
    "308 permanent redirect",
    "redirecting",
    "redirect",
}
_ERROR_TITLE_SUBSTR = (
    "bad gateway",
    "gateway timeout",
    "gateway time-out",
    "service unavailable",
    "service temporarily unavailable",
    "internal server error",
)


def is_meaningful_title(title: Any) -> bool:
    """标题是否“有意义”（可作为已确认可达依据）。

    空/过短标题、HTTP 错误页标题（403/404 及 5xx 网关/服务错误等）均判无意义：探测即便
    返回 200，错误页内容也不能据此判“已确认可达”，以探测看到的实际内容为准。
    """
    text = clean_text(title).lower()
    if len(text) < 2 or text in _MEANINGLESS_TITLE_EXACT:
        return False
    return not any(phrase in text for phrase in _ERROR_TITLE_SUBSTR)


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
