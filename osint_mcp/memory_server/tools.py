"""strategy_memory_agent MCP tool implementations."""

from __future__ import annotations

import configparser
import json
from pathlib import Path
from typing import Any

from agents.strategy_memory_agent.canonicalizer import TermResolver, make_alias_map_resolver
from agents.strategy_memory_agent.feature_store import (
    _terms_from_lesson,
    empty_feature_store,
    feature_store_to_hints,
    normalize_feature_store,
    update_feature_store,
)
from agents.strategy_memory_agent.schemas import LessonRecord
from agents.strategy_memory_agent.taxonomy import normalize_target_category
from osint_ai.ai.ai_output_validation import validate_alias_map


PROJECT_ROOT = Path(__file__).resolve().parents[2]
MEMORY_DIR = PROJECT_ROOT / "output" / "strategy_memory_agent"
FEATURE_DIR = MEMORY_DIR / "strategy_features"
CONFIG_PATH = PROJECT_ROOT / "apps" / "config" / "config.ini"


def validate_alias_map_object(alias_map: dict[str, Any]) -> dict[str, Any]:
    """确定性校验 term_canonicalizer skill 输出的 alias_map，供 agent 自检。"""
    errors = validate_alias_map(alias_map)
    return {"valid": not errors, "errors": errors}


def _config() -> configparser.ConfigParser:
    parser = configparser.ConfigParser()
    try:
        parser.read(CONFIG_PATH.as_posix(), encoding="utf-8")
    except (OSError, configparser.Error):
        pass
    return parser


def _surface_normalize_enabled() -> bool:
    try:
        return _config().getboolean("strategy_memory", "surface_normalize", fallback=True)
    except ValueError:
        return True


def _semantic_dedup_enabled() -> bool:
    try:
        return _config().getboolean("strategy_memory", "semantic_dedup", fallback=False)
    except ValueError:
        return False


def _min_confidence() -> float:
    try:
        return _config().getfloat("strategy_memory", "semantic_dedup_min_confidence", fallback=0.85)
    except ValueError:
        return 0.85


def _build_resolver(store: dict[str, Any], alias_map: dict[str, Any] | None = None) -> TermResolver:
    ai_resolver = None
    if alias_map and _semantic_dedup_enabled():
        ai_resolver = make_alias_map_resolver(alias_map, _min_confidence())
    return TermResolver(store, surface=_surface_normalize_enabled(), ai_resolver=ai_resolver)


def ping() -> dict[str, Any]:
    return {
        "ok": True,
        "message": "strategy-memory-agent pong",
        "backend": "local_category_feature_store",
    }


def remember_lessons(lessons: list[dict[str, Any]], alias_map: dict[str, Any] | None = None) -> dict[str, Any]:
    """Merge learned lessons into one category feature store per target category.

    *alias_map* is the optional AI-produced semantic merge map (from the
    term_canonicalizer skill); it is only applied when [strategy_memory]
    semantic_dedup is enabled. Its shape is {category: {field: {variant: {...}}}}.
    """
    records = _lesson_records_from_input(lessons)
    grouped: dict[str, list[LessonRecord]] = {}
    for record in records:
        grouped.setdefault(record.target_category, []).append(record)
    updated: list[dict[str, Any]] = []
    for category, items in grouped.items():
        store = _load_feature_store(category)
        category_aliases = (alias_map or {}).get(category)
        store = update_feature_store(store, items, term_resolver=_build_resolver(store, category_aliases))
        path = _feature_store_path(category)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(store, ensure_ascii=False, indent=2), encoding="utf-8")
        updated.append(
            {
                "target_category": category,
                "path": path.as_posix(),
                "lesson_count": len(items),
                "sample_runs": store.get("sample_runs"),
                "updated_at": store.get("updated_at"),
            }
        )
    return {
        "updated_categories": len(updated),
        "backend": "local_category_feature_store",
        "feature_dir": FEATURE_DIR.as_posix(),
        "updates": updated,
    }


async def remember_lessons_async(lessons: list[dict[str, Any]], alias_map: dict[str, Any] | None = None) -> dict[str, Any]:
    return remember_lessons(lessons, alias_map=alias_map)


def propose_canonicalization(lessons: list[dict[str, Any]]) -> dict[str, Any]:
    """Surface-only dry run: return residual new terms + existing canonicals per field.

    This is the input for the term_canonicalizer skill: only the terms that
    deterministic surface normalization could NOT fold are surfaced, so the AI
    decides solely on genuine semantic-synonym candidates. Writes nothing.
    """
    records = _lesson_records_from_input(lessons)
    grouped: dict[str, list[LessonRecord]] = {}
    for record in records:
        grouped.setdefault(record.target_category, []).append(record)
    categories: dict[str, Any] = {}
    for category, items in grouped.items():
        store = _load_feature_store(category)
        resolver = TermResolver(store, surface=_surface_normalize_enabled())
        fields: dict[str, dict[str, list[str]]] = {}
        for lesson in items:
            for field_name, field_terms in _terms_from_lesson(lesson).items():
                for term in field_terms:
                    _canonical, decision = resolver.resolve(field_name, term)
                    if decision.get("by") != "new":
                        continue
                    entry = fields.setdefault(field_name, {"existing": [], "new_terms": []})
                    if term not in entry["new_terms"]:
                        entry["new_terms"].append(term)
        store_features = store.get("features") if isinstance(store.get("features"), dict) else {}
        for field_name, entry in fields.items():
            entry["existing"] = list((store_features.get(field_name) or {}).keys())
        if fields:
            categories[category] = fields
    return {
        "semantic_dedup": _semantic_dedup_enabled(),
        "min_confidence": _min_confidence(),
        "categories": categories,
    }


def retrieve_strategy_hints(
    target: str | None = None,
    target_type: str | None = None,
    target_category: str | None = None,
    region: str | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    category = normalize_target_category(target_type=target_type, target_category=target_category)
    store = _load_feature_store(category)
    hints = feature_store_to_hints(store, limit=limit)
    return {
        "backend": "local_category_feature_store",
        "source": "category_feature_store",
        "target": target,
        "target_type": target_type,
        "target_category": category,
        "region": region,
        "feature_path": _feature_store_path(category).as_posix(),
        "sample_runs": store.get("sample_runs", 0),
        "hint_count": len(hints),
        "hints": hints,
    }


async def retrieve_strategy_hints_async(
    target: str | None = None,
    target_type: str | None = None,
    target_category: str | None = None,
    region: str | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    return retrieve_strategy_hints(
        target=target,
        target_type=target_type,
        target_category=target_category,
        region=region,
        limit=limit,
    )


def hints_from_lesson_data(lessons: list[dict[str, Any]], limit: int = 10) -> dict[str, Any]:
    records = _lesson_records_from_input(lessons)
    grouped: dict[str, list[LessonRecord]] = {}
    for record in records:
        grouped.setdefault(record.target_category, []).append(record)
    hints: list[dict[str, Any]] = []
    stores: list[dict[str, Any]] = []
    for category, items in grouped.items():
        base = empty_feature_store(category)
        store = update_feature_store(base, items, term_resolver=_build_resolver(base))
        stores.append(store)
        hints.extend(feature_store_to_hints(store, limit=limit))
    return {
        "category_count": len(grouped),
        "hint_count": len(hints),
        "hints": hints[: max(1, min(int(limit), 50))],
        "feature_stores": stores,
    }


def get_feature_store(
    target_type: str | None = None,
    target_category: str | None = None,
    include_candidates: bool = False,
) -> dict[str, Any]:
    """默认只返回“通用主库”（status==active 的特征）；候选缓冲 / 抑制项不进默认视图，
    避免噪音撑爆 token。需要审计全量时传 include_candidates=True。"""
    category = normalize_target_category(target_type=target_type, target_category=target_category)
    store = _load_feature_store(category)
    if not include_candidates:
        store = _active_only_view(store)
    return {
        "target_category": category,
        "path": _feature_store_path(category).as_posix(),
        "include_candidates": include_candidates,
        "store": store,
    }


def _active_only_view(store: dict[str, Any]) -> dict[str, Any]:
    from copy import deepcopy

    view = deepcopy(store)
    features = view.get("features") if isinstance(view.get("features"), dict) else {}
    kept = 0
    dropped = 0
    for field_name, terms in list(features.items()):
        if not isinstance(terms, dict):
            continue
        active = {k: v for k, v in terms.items() if isinstance(v, dict) and v.get("status") == "active"}
        dropped += len(terms) - len(active)
        kept += len(active)
        features[field_name] = active
    view["features"] = features
    view["_view"] = {"filter": "active_only", "active_terms": kept, "hidden_terms": dropped}
    return view


def list_feature_stores() -> dict[str, Any]:
    FEATURE_DIR.mkdir(parents=True, exist_ok=True)
    stores: list[dict[str, Any]] = []
    for path in sorted(FEATURE_DIR.glob("*-lessons.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        stores.append(
            {
                "target_category": data.get("target_category") or path.name.removesuffix("-lessons.json"),
                "path": path.as_posix(),
                "sample_runs": data.get("sample_runs", 0),
                "updated_at": data.get("updated_at"),
            }
        )
    return {"feature_dir": FEATURE_DIR.as_posix(), "count": len(stores), "stores": stores}


def _load_feature_store(category: str) -> dict[str, Any]:
    path = _feature_store_path(category)
    if not path.exists():
        return empty_feature_store(category)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return empty_feature_store(category)
    return normalize_feature_store(data, category)


def _feature_store_path(category: str) -> Path:
    normalized = normalize_target_category(target_category=category)
    return FEATURE_DIR / f"{normalized}-lessons.json"


def _lesson_records_from_input(lessons: Any) -> list[LessonRecord]:
    normalized = _normalize_lessons_input(lessons)
    records: list[LessonRecord] = []
    for item in normalized:
        record = LessonRecord.from_dict(item)
        record.validate()
        records.append(record)
    return records


def _normalize_lessons_input(lessons: Any) -> list[dict[str, Any]]:
    if isinstance(lessons, dict):
        lessons = lessons.get("lessons")
    if isinstance(lessons, list) and len(lessons) == 1 and isinstance(lessons[0], dict) and "lessons" in lessons[0]:
        lessons = lessons[0]["lessons"]
    if not isinstance(lessons, list):
        raise ValueError("lessons must be a list")
    for item in lessons:
        if not isinstance(item, dict):
            raise ValueError("each lesson must be an object")
    return lessons
