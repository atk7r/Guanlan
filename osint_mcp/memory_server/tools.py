"""strategy_memory_agent MCP tool implementations."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agents.strategy_memory_agent.feature_store import (
    empty_feature_store,
    feature_store_to_hints,
    normalize_feature_store,
    update_feature_store,
)
from agents.strategy_memory_agent.schemas import LessonRecord
from agents.strategy_memory_agent.taxonomy import normalize_target_category


PROJECT_ROOT = Path(__file__).resolve().parents[2]
MEMORY_DIR = PROJECT_ROOT / "output" / "strategy_memory_agent"
FEATURE_DIR = MEMORY_DIR / "strategy_features"


def ping() -> dict[str, Any]:
    return {
        "ok": True,
        "message": "strategy-memory-agent pong",
        "backend": "local_category_feature_store",
    }


def remember_lessons(lessons: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge learned lessons into one category feature store per target category."""
    records = _lesson_records_from_input(lessons)
    grouped: dict[str, list[LessonRecord]] = {}
    for record in records:
        grouped.setdefault(record.target_category, []).append(record)
    updated: list[dict[str, Any]] = []
    for category, items in grouped.items():
        store = _load_feature_store(category)
        store = update_feature_store(store, items)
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


async def remember_lessons_async(lessons: list[dict[str, Any]]) -> dict[str, Any]:
    return remember_lessons(lessons)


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
        store = update_feature_store(empty_feature_store(category), items)
        stores.append(store)
        hints.extend(feature_store_to_hints(store, limit=limit))
    return {
        "category_count": len(grouped),
        "hint_count": len(hints),
        "hints": hints[: max(1, min(int(limit), 50))],
        "feature_stores": stores,
    }


def get_feature_store(target_type: str | None = None, target_category: str | None = None) -> dict[str, Any]:
    category = normalize_target_category(target_type=target_type, target_category=target_category)
    store = _load_feature_store(category)
    return {
        "target_category": category,
        "path": _feature_store_path(category).as_posix(),
        "store": store,
    }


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
