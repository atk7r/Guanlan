"""report_agent CLI."""

from __future__ import annotations

import argparse

from agents.report_agent.report_writer import generate_report_from_collect_result


def main() -> int:
    parser = argparse.ArgumentParser(description="report_agent")
    parser.add_argument("--input", required=True, help="collect_result.json or dev_result.json")
    args = parser.parse_args()
    result = generate_report_from_collect_result(args.input)
    paths = result.get("paths", {})
    for name, path in paths.items():
        print(f"{name}：{path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

