"""collect_agent 独立命令行入口。

该入口与根目录 main.py 保持同样的精简参数集，但只执行采集，不调用
report_agent。
"""

from __future__ import annotations

import argparse
import sys

from agents.collect_agent.config_loader import resolve_mode
from agents.collect_agent.input.batch_loader import run_batch
from agents.collect_agent.workflow import run_collect_workflow
from osint_ai.config import setup_logging
from runtime.config import ENVIRONMENT_CACHE_PATH, OUTPUT_DIR
from runtime.env_guard import ensure_environment_ready, print_environment_summary, save_environment_summary_copy
from runtime.environment_cache import load_or_create_environment_cache, refresh_environment_cache


HELP_TEXT = """\
Single target:
  python -m agents.collect_agent.cli --target sjtu.edu.cn

Batch:
  python -m agents.collect_agent.cli --input-file targets.txt
  python -m agents.collect_agent.cli --input-file targets.xlsx

Environment:
  python -m agents.collect_agent.cli --check-env
  python -m agents.collect_agent.cli --refresh-env
"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="collect_agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=HELP_TEXT,
    )
    parser.add_argument("--target", help="单目标域名或主机名")
    parser.add_argument("--input-file", help="批量目标文件：txt/md/csv/xlsx/xls/json")
    parser.add_argument("--strategy", help="显式 strategy JSON 路径（已展开的 tasks）；不传则按 target_type 读 strategies/<种类>.json")
    parser.add_argument("--target-type", dest="target_type", help="目标种类（education/enterprise/government/healthcare/research/generic），决定使用哪个种类模板，默认 generic")
    parser.add_argument("--check-env", action="store_true", help="检查运行环境后退出")
    parser.add_argument("--refresh-env", action="store_true", help="刷新运行环境缓存后退出")
    args = parser.parse_args()
    setup_logging("INFO")

    if args.refresh_env:
        summary = refresh_environment_cache()
        runtime_path = save_environment_summary_copy(summary, OUTPUT_DIR / "runtime_check.json")
        print_environment_summary(summary, detected=True)
        print(f"environment cache 路径：{ENVIRONMENT_CACHE_PATH.as_posix()}")
        print(f"runtime_check.json 路径：{runtime_path.as_posix()}")
        return 0

    if args.check_env:
        summary, detected = load_or_create_environment_cache()
        runtime_path = save_environment_summary_copy(summary, OUTPUT_DIR / "runtime_check.json")
        print_environment_summary(summary, detected=detected)
        print(f"environment cache 路径：{ENVIRONMENT_CACHE_PATH.as_posix()}")
        print(f"runtime_check.json 路径：{runtime_path.as_posix()}")
        return 0

    if not args.target and not args.input_file:
        print("ERROR: 必须指定 --target 或 --input-file", file=sys.stderr)
        return 2
    if args.target and args.input_file:
        print("ERROR: --target 和 --input-file 不能同时使用", file=sys.stderr)
        return 2

    environment_summary, _ = ensure_environment_ready(refresh=False)
    mode = resolve_mode()
    args.mode = mode
    print(f"collect_agent 当前模式：{mode}（来自 apps/config/config.ini 的 collect_agent.dev）")
    if args.input_file:
        result = run_batch(args, mode, environment_summary)
        for name, path in (result.get("paths") or {}).items():
            print(f"{name}：{path}")
        return 0

    result = run_collect_workflow(args, mode, environment_summary)
    for name, path in (result.get("paths") or {}).items():
        print(f"{name}：{path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
