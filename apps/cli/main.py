"""统一命令行入口。

CLI 只保留用户运行所需的核心参数。调试、清理、安全检查和拆分输出
不再作为 CLI 参数暴露，开发者可以手工运行对应脚本。
"""

from __future__ import annotations

import argparse
import sys

from agents.collect_agent.config_loader import resolve_mode
from agents.collect_agent.input.batch_loader import run_batch
from agents.collect_agent.workflow import run_collect_workflow
from agents.report_agent.report_writer import generate_report_from_collect_result
from osint_ai.config import setup_logging
from runtime.config import ENVIRONMENT_CACHE_PATH, OUTPUT_DIR
from runtime.env_guard import ensure_environment_ready, print_environment_summary, save_environment_summary_copy
from runtime.environment_cache import load_or_create_environment_cache, refresh_environment_cache


HELP_TEXT = """\
Single target:
  python main.py --target sjtu.edu.cn

Batch:
  python main.py --input-file targets.txt
  python main.py --input-file targets.xlsx

Environment:
  python main.py --check-env
  python main.py --refresh-env
"""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="OSINT AI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=HELP_TEXT,
    )
    parser.add_argument("--target", help="单目标域名或主机名")
    parser.add_argument("--input-file", help="批量目标文件：txt/md/csv/xlsx/xls/json")
    parser.add_argument("--strategy", help="显式 strategy JSON 路径（已展开的 tasks）；不传则按 target_type 读 strategies/<种类>.json")
    parser.add_argument("--target-type", dest="target_type", help="目标种类（education/enterprise/government/healthcare/research/generic），决定使用哪个种类模板，默认 generic")
    parser.add_argument("--check-env", action="store_true", help="检查运行环境后退出")
    parser.add_argument("--refresh-env", action="store_true", help="刷新运行环境缓存后退出")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    setup_logging("INFO")

    if args.refresh_env:
        environment_summary = refresh_environment_cache()
        runtime_path = save_environment_summary_copy(environment_summary, OUTPUT_DIR / "runtime_check.json")
        print_environment_summary(environment_summary, detected=True)
        print(f"environment cache 路径：{ENVIRONMENT_CACHE_PATH.as_posix()}")
        print(f"runtime_check.json 路径：{runtime_path.as_posix()}")
        return 0

    if args.check_env:
        environment_summary, detected = load_or_create_environment_cache()
        runtime_path = save_environment_summary_copy(environment_summary, OUTPUT_DIR / "runtime_check.json")
        print_environment_summary(environment_summary, detected=detected)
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
        _print_batch_result(result)
        return 0

    collect_result = run_collect_workflow(args, mode, environment_summary)
    paths = collect_result.get("paths", {})
    if mode == "full":
        report_result = generate_report_from_collect_result(paths["collect_result"])
        report_paths = report_result.get("paths", {})
        print(f"collect_result 路径：{paths.get('collect_result')}")
        print(f"report.md 路径：{report_paths.get('report')}")
        print(f"asset_map.html 路径：{report_paths.get('asset_map')}")
    else:
        print(f"dev_result 路径：{paths.get('dev_result')}")
    return 0


def _print_batch_result(result: dict[str, object]) -> None:
    print(f"batch_id：{result.get('batch_id')}")
    print(f"mode：{result.get('mode')}")
    print(f"total_targets：{result.get('total_targets')}")
    print(f"success_targets：{result.get('success_targets')}")
    print(f"failed_targets：{result.get('failed_targets')}")
    print(f"skipped_targets：{result.get('skipped_targets')}")
    for name, path in (result.get("paths") or {}).items():  # type: ignore[union-attr]
        print(f"{name}：{path}")


if __name__ == "__main__":
    raise SystemExit(main())
