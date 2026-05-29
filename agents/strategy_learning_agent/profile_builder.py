"""Build learning configuration from AI/skill output.

This module validates and normalizes an AI-generated profile. It intentionally
does not contain domain/business keyword lists.
"""

from __future__ import annotations

from typing import Any

from agents.strategy_learning_agent.schemas import LearningConfig


MAX_KEYWORDS = 80
MAX_MARKERS = 80
MAX_TERM_LENGTH = 80


def build_learning_config(ai_profile: dict[str, Any]) -> LearningConfig:
    """Normalize an AI-generated learning profile into LearningConfig."""
    return LearningConfig(
        high_value_keywords=_clean_terms(ai_profile.get("high_value_keywords"), MAX_KEYWORDS),
        pattern_markers=_clean_terms(ai_profile.get("pattern_markers"), MAX_MARKERS),
        keyword_candidates=_clean_terms(ai_profile.get("keyword_candidates"), MAX_KEYWORDS),
        default_pattern=_clean_default_pattern(ai_profile.get("default_pattern")),
        source=str(ai_profile.get("source") or "ai_skill"),
        max_learned_keywords=max(1, min(int(ai_profile.get("max_learned_keywords") or 20), 50)),
    )


def profile_to_dict(config: LearningConfig) -> dict[str, Any]:
    return {
        "high_value_keywords": list(config.high_value_keywords),
        "pattern_markers": list(config.pattern_markers),
        "keyword_candidates": list(config.keyword_candidates),
        "default_pattern": config.default_pattern,
        "source": config.source,
        "max_learned_keywords": config.max_learned_keywords,
    }


def _clean_terms(value: object, limit: int) -> tuple[str, ...]:
    if isinstance(value, str):
        raw_terms = [value]
    elif isinstance(value, (list, tuple, set)):
        raw_terms = [str(item) for item in value]
    else:
        raw_terms = []
    seen: set[str] = set()
    terms: list[str] = []
    for item in raw_terms:
        term = " ".join(item.replace("\r", " ").replace("\n", " ").split()).strip()
        if not term or len(term) > MAX_TERM_LENGTH:
            continue
        key = term.lower()
        if key in seen:
            continue
        seen.add(key)
        terms.append(term)
        if len(terms) >= limit:
            break
    return tuple(terms)


def _clean_default_pattern(value: object) -> str:
    text = str(value or "general_domain_scope").strip()
    if not text:
        return "general_domain_scope"
    return "".join(ch if ch.isalnum() or ch in {"_", "-"} else "_" for ch in text)[:80]
