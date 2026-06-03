"""Prune redundancy from existing strategy feature stores (structural backfill).

The writer (``feature_store.update_feature_store``) no longer stores per-term
``value`` (the key already is the value), no longer copies the lesson text into
every term's ``examples`` (lesson sentences now live in a deduped store-level
``examples`` pool), and filters stopword terms. This tool applies the same
shrink to old ``*-lessons.json`` files written before that change.

It is a local maintenance tool: default mode is dry-run; ``--write`` is required
to modify files.
"""

from __future__ import annotations

import argparse
import json
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agents.strategy_memory_agent.feature_store import (  # noqa: E402
    FEATURE_FIELDS,
    MAX_STORE_EXAMPLES,
    _clean_term,
    normalize_feature_store,
)
from agents.strategy_memory_agent.schemas import utc_now_iso  # noqa: E402

FEATURE_DIR = PROJECT_ROOT / "output" / "strategy_memory_agent" / "strategy_features"
DEFAULT_CATEGORIES = ("generic", "education", "enterprise", "government", "healthcare", "research")


def prune_feature_store(store: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return a shrunk copy of *store* plus a change summary.

    - drop per-term ``value`` and ``examples`` fields;
    - hoist every term's lesson sentences into the deduped store-level pool;
    - drop terms whose key is a stopword / out-of-range (``_clean_term`` rejects).
    """
    category = str(store.get("target_category") or "generic")
    result = normalize_feature_store(deepcopy(store), category)
    features = result.get("features") if isinstance(result.get("features"), dict) else {}
    pool: list[str] = [str(x) for x in (result.get("examples") or []) if str(x or "").strip()]

    dropped_terms = 0
    dropped_value = 0
    dropped_examples = 0
    for field_name in FEATURE_FIELDS:
        bucket = features.get(field_name) if isinstance(features.get(field_name), dict) else {}
        kept: dict[str, Any] = {}
        for key, record in bucket.items():
            if not isinstance(record, dict):
                continue
            for ex in record.get("examples") or []:
                text = str(ex or "").strip()
                if text and text not in pool:
                    pool.append(text)
            if "value" in record:
                dropped_value += 1
            if "examples" in record:
                dropped_examples += 1
            if not _clean_term(key):  # stopword / too short / too long
                dropped_terms += 1
                continue
            record.pop("value", None)
            record.pop("examples", None)
            kept[key] = record
        features[field_name] = kept

    result["features"] = features
    result["examples"] = pool[-MAX_STORE_EXAMPLES:]
    changed = bool(dropped_terms or dropped_value or dropped_examples)
    if changed:
        result["updated_at"] = utc_now_iso()
    summary = {
        "target_category": result.get("target_category"),
        "changed": changed,
        "dropped_stopword_terms": dropped_terms,
        "terms_value_field_removed": dropped_value,
        "terms_examples_field_removed": dropped_examples,
        "store_examples": len(result["examples"]),
    }
    return result, summary


def _process(path: Path, write: bool) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    before = len(json.dumps(raw, ensure_ascii=False))
    pruned, summary = prune_feature_store(raw)
    after = len(json.dumps(pruned, ensure_ascii=False))
    summary["path"] = path.as_posix()
    summary["bytes_before"] = before
    summary["bytes_after"] = after
    summary["bytes_saved"] = before - after
    if write and summary["changed"]:
        path.write_text(json.dumps(pruned, ensure_ascii=False, indent=2), encoding="utf-8")
        summary["written"] = True
    else:
        summary["written"] = False
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--category", action="append", default=[], help="只处理指定分类，可重复；默认全部")
    parser.add_argument("--feature-dir", default=str(FEATURE_DIR), help="特征库目录")
    parser.add_argument("--write", action="store_true", help="落盘；默认 dry-run 只打印")
    args = parser.parse_args(argv)

    feature_dir = Path(args.feature_dir)
    categories = args.category or list(DEFAULT_CATEGORIES)
    total_saved = 0
    for category in categories:
        path = feature_dir / f"{category}-lessons.json"
        if not path.exists():
            continue
        summary = _process(path, args.write)
        total_saved += summary["bytes_saved"]
        mode = "WRITE" if summary["written"] else "DRY "
        print(
            f"[{mode}] {category:11} "
            f"saved={summary['bytes_saved']//1024}KB ({summary['bytes_before']//1024}->{summary['bytes_after']//1024}KB) "
            f"value_removed={summary['terms_value_field_removed']} "
            f"examples_removed={summary['terms_examples_field_removed']} "
            f"stopword_terms_dropped={summary['dropped_stopword_terms']} "
            f"store_examples={summary['store_examples']}"
        )
    print(f"总计可省 {total_saved//1024}KB ({'已写入' if args.write else 'dry-run，加 --write 落盘'})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
