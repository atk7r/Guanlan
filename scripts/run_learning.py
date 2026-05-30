"""CLI launcher for the standalone learning + memory workflow.

Learning/memory are decoupled from collect (main.py). Run this after a collect
to fold the run's verified assets into the category feature store.

Usage::

    .venv/Scripts/python.exe scripts/run_learning.py \
        --target tsinghua.edu.cn --target-type education \
        --collect output/collect_agent/full_results/tsinghua.edu.cn_<ts>.json

    # dry run (no write): surface residual terms for AI semantic dedup
    .venv/Scripts/python.exe scripts/run_learning.py ... --no-write

Keyword learning is config-free by default; pass --keyword / --high-value to
seed candidates the learner will look for in verified assets.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agents.strategy_learning_agent.workflow import run_learning_workflow  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]

    parser = argparse.ArgumentParser(description="Run the standalone learning + memory workflow.")
    parser.add_argument("--target", required=True, help="采集目标（域名/主机）")
    parser.add_argument("--target-type", dest="target_type", default="generic", help="目标种类，决定特征库分类")
    parser.add_argument("--collect", dest="collect_result_path", required=True, help="collect JSON 路径")
    parser.add_argument("--region", default=None, help="可选地区标签")
    parser.add_argument("--keyword", action="append", default=[], help="keyword_candidate，可重复")
    parser.add_argument("--high-value", action="append", default=[], help="high_value_keyword，可重复")
    parser.add_argument("--alias-map", default=None, help="AI 语义合并 alias_map 的 JSON 文件路径（semantic_dedup 开启时生效）")
    parser.add_argument("--no-write", action="store_true", help="不写记忆库，仅产出残差归一化提案（dry run）")
    args = parser.parse_args(argv)

    learning_config = None
    if args.keyword or args.high_value:
        learning_config = {
            "keyword_candidates": args.keyword,
            "high_value_keywords": args.high_value,
        }

    alias_map = None
    if args.alias_map:
        alias_map = json.loads(Path(args.alias_map).expanduser().read_text(encoding="utf-8"))

    result = run_learning_workflow(
        target=args.target,
        target_type=args.target_type,
        collect_result_path=args.collect_result_path,
        region=args.region,
        learning_config=learning_config,
        alias_map=alias_map,
        write_memory=not args.no_write,
    )

    print(f"target={result['target']}  type={result['target_type']}  lessons={result['lesson_count']}")
    print(f"collect={result['collect_result_path']}")
    if result.get("memory"):
        for upd in result["memory"].get("updates", []):
            print(f"memory<-{upd.get('target_category')}: path={upd.get('path')} sample_runs={upd.get('sample_runs')}")
    if result.get("canonicalization"):
        canon = result["canonicalization"]
        print(f"dry-run canonicalization: semantic_dedup={canon.get('semantic_dedup')} categories={list((canon.get('categories') or {}).keys())}")
    print(f"summary={result['summary_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
