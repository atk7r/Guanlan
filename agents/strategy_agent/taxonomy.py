"""Target category normalization for strategy template selection.

把 target_type / target_category 归一到 strategies/<category>.json 的扁平分类，
供 strategy_agent 选取基础策略模板。纯函数，无外部依赖。
"""

from __future__ import annotations


DEFAULT_CATEGORY = "generic"

CATEGORY_ALIASES: dict[str, str] = {
    "company": "enterprise",
    "corporation": "enterprise",
    "corp": "enterprise",
    "business": "enterprise",
    "enterprise": "enterprise",
    "企业": "enterprise",
    "公司": "enterprise",
    "education": "education",
    "edu": "education",
    "school": "education",
    "college": "education",
    "university": "education",
    "academy": "education",
    "教育": "education",
    "高校": "education",
    "大学": "education",
    "government": "government",
    "gov": "government",
    "agency": "government",
    "政府": "government",
    "政务": "government",
    "hospital": "healthcare",
    "healthcare": "healthcare",
    "medical": "healthcare",
    "health": "healthcare",
    "医院": "healthcare",
    "医疗": "healthcare",
    "research": "research",
    "institute": "research",
    "lab": "research",
    "科研": "research",
    "研究所": "research",
    "generic": "generic",
    "unknown": "generic",
}


def normalize_target_category(target_type: str | None = None, target_category: str | None = None) -> str:
    raw = (target_category or target_type or DEFAULT_CATEGORY).strip().lower()
    if not raw:
        return DEFAULT_CATEGORY
    return CATEGORY_ALIASES.get(raw, raw)
