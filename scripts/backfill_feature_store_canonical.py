"""Backfill existing strategy feature stores with surface canonicalization.

The memory agent canonicalizes new terms during updates. This script applies the
same deterministic surface folding to old ``*-lessons.json`` files. It is a
local maintenance tool: default mode is dry-run, and ``--write`` is required to
modify files.
"""

from __future__ import annotations

import argparse
import json
from copy import deepcopy
from pathlib import Path
from typing import Any

from agents.strategy_memory_agent.canonicalizer import TermResolver
from agents.strategy_memory_agent.feature_store import FEATURE_FIELDS, normalize_feature_store
from agents.strategy_memory_agent.schemas import utc_now_iso


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FEATURE_DIR = PROJECT_ROOT / "output" / "strategy_memory_agent" / "strategy_features"
DEFAULT_CATEGORIES = ("generic", "education", "enterprise", "government", "healthcare", "research")


def backfill_feature_store(store: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return a canonicalized copy of *store* plus a small change summary."""
    category = str(store.get("target_category") or "generic")
    result = normalize_feature_store(deepcopy(store), category)
    original_features = result.get("features") if isinstance(result.get("features"), dict) else {}
    new_features = {field: {} for field in FEATURE_FIELDS}
    changes: list[dict[str, Any]] = []

    for field_name in FEATURE_FIELDS:
        source_bucket = original_features.get(field_name) if isinstance(original_features.get(field_name), dict) else {}
        resolver_store = {"features": {field_name: new_features[field_name]}}
        resolver = TermResolver(resolver_store)
        for key, record in source_bucket.items():
            term = str((record or {}).get("value") or key) if isinstance(record, dict) else str(key)
            canonical, decision = resolver(field_name, term)
            incoming = _feature_record(record, term)
            if canonical in new_features[field_name]:
                merged = _merge_records(new_features[field_name][canonical], incoming)
                _record_alias(merged, canonical, term, decision)
                new_features[field_name][canonical] = merged
                changes.append({"field": field_name, "variant": term, "canonical": canonical, "by": decision.get("by")})
            else:
                new_features[field_name][canonical] = incoming

    result["features"] = new_features
    if changes:
        result["updated_at"] = utc_now_iso()
    summary = {
        "target_category": result.get("target_category"),
        "changed": bool(changes),
        "merged_terms": len(changes),
        "changes": changes,
    }
    return result, summary


def _feature_record(record: object, term: str) -> dict[str, Any]:
    if isinstance(record, dict):
        item = deepcopy(record)
    else:
        item = {}
    now = utc_now_iso()
    item.pop("value", None)  # 结构瘦身：key 即 value，不再冗存
    item.setdefault("weight", 0.5)
    item.setdefault("confidence", 0.5)
    item.setdefault("hits", 0)
    item.setdefault("positive_hits", 0)
    item.setdefault("negative_hits", 0)
    item.setdefault("observations", 0)
    item.setdefault("status", "candidate")
    item.setdefault("first_seen", now)
    item.setdefault("last_seen", now)
    item.setdefault("sources", [])
    item.setdefault("patterns", [])
    item.pop("examples", None)  # 结构瘦身：lesson 溯源句上移到 store 顶层 examples 池
    return item


def _merge_records(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = deepcopy(existing)
    for key in ("hits", "positive_hits", "negative_hits", "observations"):
        merged[key] = int(merged.get(key) or 0) + int(incoming.get(key) or 0)
    merged["weight"] = round(max(float(merged.get("weight") or 0.0), float(incoming.get("weight") or 0.0)), 4)
    merged["confidence"] = round(max(float(merged.get("confidence") or 0.0), float(incoming.get("confidence") or 0.0)), 4)
    merged["first_seen"] = min(str(merged.get("first_seen") or ""), str(incoming.get("first_seen") or "")) or incoming.get("first_seen")
    merged["last_seen"] = max(str(merged.get("last_seen") or ""), str(incoming.get("last_seen") or "")) or incoming.get("last_seen")
    merged.pop("value", None)
    merged.pop("examples", None)
    for key in ("sources", "patterns", "aliases", "alias_log"):
        merged[key] = _merge_lists(merged.get(key), incoming.get(key), limit=30 if key in {"aliases", "alias_log"} else 20)
    merged["status"] = _status_for_record(merged)
    return merged


def _record_alias(feature: dict[str, Any], canonical: str, variant: str, decision: dict[str, Any]) -> None:
    text = str(variant or "").strip()
    if not text or text == str(canonical or ""):
        return
    aliases = _merge_lists(feature.get("aliases"), [text], limit=30)
    feature["aliases"] = aliases
    log = list(feature.get("alias_log") or [])
    log.append({"variant": text, "by": str(decision.get("by") or "surface_norm"), "at": utc_now_iso()})
    feature["alias_log"] = log[-30:]


def _merge_lists(left: object, right: object, limit: int) -> list[Any]:
    result: list[Any] = []
    seen: set[str] = set()
    for values in (left, right):
        if not isinstance(values, list):
            continue
        for value in values:
            marker = json.dumps(value, ensure_ascii=False, sort_keys=True) if isinstance(value, dict) else str(value)
            if marker in seen:
                continue
            seen.add(marker)
            result.append(value)
    return result[-limit:]


def _status_for_record(record: dict[str, Any]) -> str:
    weight = float(record.get("weight") or 0.0)
    observations = int(record.get("observations") or 0)
    if weight < 0.25:
        return "suppressed"
    if weight >= 0.65 or observations >= 3:
        return "active"
    return "candidate"


def _load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _paths_for(categories: list[str], feature_dir: Path) -> list[Path]:
    selected = DEFAULT_CATEGORIES if categories == ["all"] else tuple(categories)
    return [feature_dir / f"{category}-lessons.json" for category in selected]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Backfill strategy feature stores with surface canonicalization.")
    parser.add_argument("--category", action="append", default=["all"], help="Category to process, or all. May be repeated.")
    parser.add_argument("--feature-dir", default=str(FEATURE_DIR), help="Directory containing <category>-lessons.json files.")
    parser.add_argument("--write", action="store_true", help="Write changes. Omit for dry-run.")
    args = parser.parse_args(argv)

    feature_dir = Path(args.feature_dir)
    summaries: list[dict[str, Any]] = []
    for path in _paths_for(args.category, feature_dir):
        if not path.exists():
            continue
        updated, summary = backfill_feature_store(_load_json(path))
        summary["path"] = path.as_posix()
        summaries.append(summary)
        if args.write and summary["changed"]:
            _write_json(path, updated)

    print(json.dumps({"dry_run": not args.write, "files": summaries}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
