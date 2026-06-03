"""Category-level strategy feature store.

The memory agent stores one strategy feature file per target category. It does
not store assets and does not replace collection. Each update merges learned
query terms into long-lived feature weights for the next strategy iteration.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

from agents.strategy_memory_agent.schemas import LessonRecord, utc_now_iso
from agents.strategy_memory_agent.taxonomy import normalize_target_category

# Injected term canonicalizer: (field, term) -> (canonical_key, decision).
# None keeps the legacy behaviour where every distinct string is its own key.
TermResolver = Callable[[str, str], "tuple[str, dict[str, Any]]"]


FEATURE_FIELDS = (
    "title",
    "body",
    "banner",
    "server",
    "product",
    "app",
    "header",
    "path",
    "url",
    "port",
    "protocol",
    "cert",
    "org",
    "icp",
    "icon_hash",
    "host",
    "target_type_keywords",
)

FIELD_ALIASES = {
    "organization": "org",
    "favicon_hash": "icon_hash",
}

# 纯噪音单词：英文功能词 + 通用占位词。仅整词命中（小写）时丢弃，避免一次性
# 停用词膨胀特征库；多词短语（如 "Welcome to ... College"）不受影响。领域词
# （China/Education/Research 等）保守保留，不在此表。
STOPWORDS = frozenset(
    {
        "the", "and", "for", "on", "to", "of", "in", "is", "are", "with",
        "by", "or", "at", "as", "be", "an", "a", "from", "this", "that",
        "welcome", "loading", "page", "untitled", "default", "none", "null",
        "home", "index", "test", "http", "https", "html", "www", "error",
    }
)

# store 顶层 lesson 溯源句去重池上限：lesson 文本不再逐 term 冗存。
MAX_STORE_EXAMPLES = 50

# 跨目标复现阈值：一个指纹在 >=2 个不同目标上出现过才算“通用”、可转正进主库。
# 只在单个目标出现的专有名 / 一次性 hash 留在候选缓冲（不进默认视图、不进 hints）。
MIN_RECURRENCE = 2

# term 级保留每个特征贡献过的目标，用于算复现度；上限避免膨胀。
MAX_TERM_TARGETS = 20

# 强高价值入口关键词：命中即豁免复现要求（单目标也转正），聚焦认证/VPN/OA/邮件/
# 管理端等真入口；刻意不含 “系统/管理/集团” 这类宽词，避免把 count==1 噪音放进主库。
HIGH_VALUE_ENTRY_KEYWORDS = (
    "vpn", "webvpn", "sso", "cas", "auth", "login", "portal", "oa",
    "admin", "owa", "exchange", "mail", "邮件", "登录", "统一认证",
    "身份认证", "统一身份认证",
)


def _is_high_value_term(term: str) -> bool:
    text = str(term or "").lower()
    return any(keyword in text for keyword in HIGH_VALUE_ENTRY_KEYWORDS)


def empty_feature_store(target_category: str) -> dict[str, Any]:
    category = normalize_target_category(target_category=target_category)
    now = utc_now_iso()
    return {
        "schema_version": "1.0",
        "target_category": category,
        "created_at": now,
        "updated_at": now,
        "sample_runs": 0,
        "features": {field: {} for field in FEATURE_FIELDS},
        "examples": [],
        "update_history": [],
    }


def normalize_feature_store(data: dict[str, Any] | None, target_category: str) -> dict[str, Any]:
    store = empty_feature_store(target_category)
    if isinstance(data, dict):
        store.update({key: value for key, value in data.items() if key not in {"features", "update_history"}})
        features = data.get("features") if isinstance(data.get("features"), dict) else {}
        store["features"] = {field: dict(features.get(field) or {}) for field in FEATURE_FIELDS}
        store["examples"] = [str(x) for x in (data.get("examples") or []) if str(x or "").strip()][-MAX_STORE_EXAMPLES:]
        store["update_history"] = list(data.get("update_history") or [])[-30:]
    store["target_category"] = normalize_target_category(target_category=store.get("target_category") or target_category)
    return store


def update_feature_store(
    store: dict[str, Any],
    lessons: list[LessonRecord],
    term_resolver: TermResolver | None = None,
) -> dict[str, Any]:
    result = normalize_feature_store(store, str(store.get("target_category") or "generic"))
    changed = 0
    for lesson in lessons:
        terms = _terms_from_lesson(lesson)
        for field_name, field_terms in terms.items():
            bucket = result["features"].setdefault(field_name, {})
            for term, count in field_terms.items():
                canonical, decision = term_resolver(field_name, term) if term_resolver else (term, {"by": "identity"})
                feature = _feature_record(bucket.get(canonical), canonical, lesson)
                _update_feature(feature, canonical, lesson, count)
                if canonical != term:
                    _record_alias(feature, canonical, term, decision)
                bucket[canonical] = feature
                changed += 1
    examples = list(result.get("examples") or [])
    for lesson in lessons:
        text = str(lesson.lesson or "").strip()
        if text and text not in examples:
            examples.append(text)
    result["examples"] = examples[-MAX_STORE_EXAMPLES:]
    now = utc_now_iso()
    result["updated_at"] = now
    result["sample_runs"] = int(result.get("sample_runs") or 0) + 1
    result["update_history"] = [
        *list(result.get("update_history") or [])[-29:],
        {
            "updated_at": now,
            "lesson_count": len(lessons),
            "changed_features": changed,
            "targets": sorted({lesson.target for lesson in lessons if lesson.target}),
            "regions": sorted({str(lesson.region) for lesson in lessons if lesson.region}),
        },
    ]
    return result


def feature_store_to_hints(store: dict[str, Any], limit: int = 10) -> list[dict[str, Any]]:
    features = store.get("features") if isinstance(store.get("features"), dict) else {}
    ranked = sorted(_iter_features(features), key=lambda item: (item["weight"], item["confidence"], item["hits"]), reverse=True)
    selected: dict[str, list[str]] = {}
    for item in ranked:
        if len(_flatten_terms(selected)) >= max(1, min(int(limit), 50)):
            break
        # 只取“转正”的通用特征：跨目标复现达标或高价值入口；候选缓冲不进 hints。
        if item["status"] != "active" or item["weight"] < 0.35:
            continue
        selected.setdefault(item["field"], []).append(item["value"])
    if not selected:
        return []
    weight = max((item["weight"] for item in ranked), default=0.5)
    reason = f"{store.get('target_category')} 策略特征库字段化补充"
    return [
        _hint("fofa", selected, weight, reason),
        _hint("quake", selected, weight, reason),
    ]


def _terms_from_lesson(lesson: LessonRecord) -> dict[str, dict[str, int]]:
    metrics = lesson.metrics or {}
    raw_terms = metrics.get("learned_query_terms") if isinstance(metrics.get("learned_query_terms"), dict) else {}
    normalized: dict[str, dict[str, int]] = {}
    for raw_field, raw_values in raw_terms.items():
        field_name = _normalize_field_name(str(raw_field))
        values = _counts_from_value(raw_values)
        if values:
            normalized.setdefault(field_name, {})
            _merge_counts(normalized[field_name], values)
    keywords = _counts_from_value(metrics.get("target_type_keywords") or metrics.get("learned_keywords") or {})
    if keywords:
        normalized.setdefault("target_type_keywords", {})
        _merge_counts(normalized["target_type_keywords"], keywords)
    return normalized


def _counts_from_value(value: object) -> dict[str, int]:
    if isinstance(value, dict):
        return {_clean_term(term): max(1, int(count or 1)) for term, count in value.items() if _clean_term(term)}
    if isinstance(value, list):
        counts: dict[str, int] = {}
        for item in value:
            term = _clean_term(item)
            if term:
                counts[term] = counts.get(term, 0) + 1
        return counts
    term = _clean_term(value)
    return {term: 1} if term else {}


def _merge_counts(target: dict[str, int], incoming: dict[str, int]) -> None:
    for term, count in incoming.items():
        target[term] = target.get(term, 0) + count


def _feature_record(existing: object, term: str, lesson: LessonRecord) -> dict[str, Any]:
    if isinstance(existing, dict):
        return deepcopy(existing)
    now = utc_now_iso()
    return {
        "weight": 0.5,
        "confidence": 0.5,
        "hits": 0,
        "positive_hits": 0,
        "negative_hits": 0,
        "observations": 0,
        "status": "candidate",
        "first_seen": now,
        "last_seen": now,
        "sources": [],
        "patterns": [],
        "targets": [],
    }


def _update_feature(feature: dict[str, Any], canonical: str, lesson: LessonRecord, count: int) -> None:
    effect_delta = {"positive": 0.10, "neutral": 0.02, "negative": -0.10}.get(lesson.effect, 0.0)
    confidence = max(0.0, min(1.0, float(lesson.confidence)))
    feature["hits"] = int(feature.get("hits") or 0) + count
    feature["observations"] = int(feature.get("observations") or 0) + 1
    if lesson.effect == "positive":
        feature["positive_hits"] = int(feature.get("positive_hits") or 0) + count
    if lesson.effect == "negative":
        feature["negative_hits"] = int(feature.get("negative_hits") or 0) + count
    feature["weight"] = round(max(0.05, min(0.95, float(feature.get("weight") or 0.5) + effect_delta * confidence)), 4)
    old_confidence = float(feature.get("confidence") or 0.5)
    feature["confidence"] = round(max(old_confidence, confidence), 4)
    feature["last_seen"] = utc_now_iso()
    _append_unique(feature, "targets", lesson.target, limit=MAX_TERM_TARGETS)
    feature["status"] = _status_for_feature(feature, canonical)
    _append_unique(feature, "sources", lesson.collector)
    _append_unique(feature, "patterns", lesson.pattern)


def _status_for_feature(feature: dict[str, Any], term: str = "") -> str:
    """可达性无关的“通用度”分层：

    - suppressed：权重过低，噪音；
    - active（进主库 / hints / 默认视图）：高价值入口，或跨 >=MIN_RECURRENCE 个目标复现的通用指纹；
    - candidate（候选缓冲，不进默认视图 / hints）：尚未复现的单目标专有词，等后续复现转正或被清理。
    """
    weight = float(feature.get("weight") or 0.0)
    if weight < 0.25:
        return "suppressed"
    target_count = len({str(t) for t in (feature.get("targets") or []) if str(t or "").strip()})
    if _is_high_value_term(term) or target_count >= MIN_RECURRENCE:
        return "active"
    return "candidate"


def _record_alias(feature: dict[str, Any], canonical: str, variant: str, decision: dict[str, Any]) -> None:
    """Record that *variant* was merged into *canonical* feature (auditable)."""
    text = str(variant or "").strip()
    if not text or text == str(canonical or ""):
        return
    aliases = list(feature.get("aliases") or [])
    if text not in aliases:
        aliases.append(text)
    feature["aliases"] = aliases[-30:]
    log = list(feature.get("alias_log") or [])
    log.append({"variant": text, "by": str(decision.get("by") or ""), "at": utc_now_iso()})
    feature["alias_log"] = log[-30:]


def _append_unique(feature: dict[str, Any], key: str, value: object, limit: int = 20) -> None:
    text = str(value or "").strip()
    if not text:
        return
    items = list(feature.get(key) or [])
    if text not in items:
        items.append(text)
    feature[key] = items[-limit:]


def _iter_features(features: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for field_name, terms in features.items():
        if not isinstance(terms, dict):
            continue
        for value, record in terms.items():
            if not isinstance(record, dict):
                continue
            result.append(
                {
                    "field": field_name,
                    "value": str(record.get("value") or value),
                    "weight": float(record.get("weight") or 0.0),
                    "confidence": float(record.get("confidence") or 0.0),
                    "hits": int(record.get("hits") or 0),
                    "status": str(record.get("status") or "candidate"),
                }
            )
    return result


def _hint(collector: str, query_terms: dict[str, list[str]], weight: float, reason: str) -> dict[str, Any]:
    return {
        "type": "supplement",
        "collector": collector,
        "pattern": "category_feature_store",
        "query_template": _query_template(collector, query_terms),
        "keywords": _flatten_terms(query_terms),
        "query_terms": query_terms,
        "reason": reason,
        "weight": round(max(0.0, min(1.0, weight)), 4),
        "source_lessons": [reason],
    }


def _query_template(collector: str, query_terms: dict[str, list[str]]) -> str:
    clauses: list[str] = []
    for field_name, values in _ordered_terms(query_terms):
        for value in values[:5]:
            clause = _clause(collector, field_name, value)
            if clause:
                clauses.append(clause)
    joiner = " || " if collector == "fofa" else " OR "
    scope = 'domain="{target}" && ' if collector == "fofa" else 'domain:"{target}" AND '
    return scope + "(" + joiner.join(_dedupe(clauses)[:12]) + ")"


def _ordered_terms(query_terms: dict[str, list[str]]) -> list[tuple[str, list[str]]]:
    priority = ("title", "target_type_keywords", "server", "product", "app", "banner", "body", "path", "url", "protocol", "port", "icon_hash", "header", "org", "icp", "cert", "host")
    return [(field, query_terms[field]) for field in priority if query_terms.get(field)]


def _clause(collector: str, field_name: str, value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    if collector == "fofa":
        mapping = {
            "title": f'title="{escaped}"',
            "target_type_keywords": f'title="{escaped}"',
            "server": f'server="{escaped}"',
            "product": f'app="{escaped}"',
            "app": f'app="{escaped}"',
            "banner": f'body="{escaped}"',
            "body": f'body="{escaped}"',
            "path": f'url="{escaped}"',
            "url": f'url="{escaped}"',
            "protocol": f'protocol="{escaped}"',
            "port": f'port="{escaped}"' if value.isdigit() else "",
            "icon_hash": f'icon_hash="{escaped}"',
            "header": f'header="{escaped}"',
            "org": f'org="{escaped}"',
            "icp": f'icp="{escaped}"',
            "cert": f'cert="{escaped}"',
            "host": f'host="{escaped}"',
        }
        return mapping.get(field_name, "")
    mapping = {
        "title": f'title:"{escaped}"',
        "target_type_keywords": f'title:"{escaped}"',
        "server": f'server:"{escaped}"',
        "product": f'product:"{escaped}"',
        "app": f'app:"{escaped}"',
        "banner": f'body:"{escaped}"',
        "body": f'body:"{escaped}"',
        "path": f'url:"{escaped}"',
        "url": f'url:"{escaped}"',
        "protocol": f'protocol:"{escaped}"',
        "port": f"port:{escaped}" if value.isdigit() else "",
        "icon_hash": f'favicon.hash:"{escaped}"',
        "header": f'header:"{escaped}"',
        "org": f'org:"{escaped}"',
        "icp": f'icp:"{escaped}"',
        "cert": f'cert:"{escaped}"',
        "host": f'host:"{escaped}"',
    }
    return mapping.get(field_name, "")


def _flatten_terms(query_terms: dict[str, list[str]]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for _field, values in _ordered_terms(query_terms):
        for value in values:
            key = value.lower()
            if key in seen:
                continue
            seen.add(key)
            result.append(value)
    return result


def _normalize_field_name(field_name: str) -> str:
    normalized = FIELD_ALIASES.get(field_name, field_name)
    return normalized if normalized in FEATURE_FIELDS else "target_type_keywords"


def _clean_term(value: object) -> str:
    text = " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split()).strip()
    if len(text) < 2 or len(text) > 80:
        return ""
    if text.lower() in STOPWORDS:
        return ""
    return text


def _dedupe(items: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result
