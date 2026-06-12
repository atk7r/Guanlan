"""collect_agent MCP server built with the official Python SDK."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from osint_mcp.collect_server import tools as mcp_tools


mcp = FastMCP("collect-agent-mcp", json_response=True)


@mcp.tool(description="collect-agent MCP 健康检查。指令示例：调用 ping，参数 {}。")
def ping() -> dict[str, Any]:
    return mcp_tools.ping()


@mcp.tool(description="读取或刷新运行环境缓存，并返回脱敏后的环境摘要。指令示例：调用 check_env，参数 {\"refresh\": false}；如需强制刷新，参数 {\"refresh\": true}。")
def check_env(refresh: bool = False) -> dict[str, Any]:
    return mcp_tools.check_env(refresh=refresh)


@mcp.tool(description="校验 strategy JSON 文件，不执行 collector。指令示例：调用 validate_strategy，参数 {\"strategy_path\": \"output/strategy_agent/generated/example.iterated.json\"}。")
def validate_strategy(strategy_path: str) -> dict[str, Any]:
    return mcp_tools.validate_strategy(strategy_path=strategy_path)


@mcp.tool(description="按 apps/config/config.ini 自动选择 dev/full 并执行单目标采集。collect-agent 只负责采集，不读取或写入策略记忆。不传 strategy_path 时按 target_type 读 strategies/<种类>.json 模板（默认 generic）。指令示例：调用 run_collect，参数 {\"target\": \"example.com\", \"target_type\": \"education\"}；指定策略时使用 {\"target\": \"example.com\", \"strategy_path\": \"output/strategy_agent/generated/example.iterated.json\"}。")
def run_collect(
    target: str,
    strategy_path: str | None = None,
    target_type: str | None = None,
) -> dict[str, Any]:
    return mcp_tools.run_collect(target=target, strategy_path=strategy_path, target_type=target_type)


@mcp.tool(description="导入目标文件，并按 apps/config/config.ini 自动选择 dev/full 后批量采集。不传 strategy_path 时按 target_type 读 strategies/<种类>.json 模板（默认 generic）。指令示例：调用 run_batch_import，参数 {\"input_file\": \"targets.xlsx\", \"target_type\": \"education\"}；指定策略时使用 {\"input_file\": \"targets.csv\", \"strategy_path\": \"output/strategy_agent/generated/example.iterated.json\"}。")
def run_batch_import(input_file: str, strategy_path: str | None = None, target_type: str | None = None) -> dict[str, Any]:
    return mcp_tools.run_batch_import(input_file=input_file, strategy_path=strategy_path, target_type=target_type)


@mcp.tool(description="列出 collect_agent 的 full/dev/batch 输出 JSON 文件。指令示例：调用 list_collect_results，参数 {\"kind\": \"dev\", \"limit\": 10}；kind 可选 full、dev、batch。")
def list_collect_results(kind: str = "full", limit: int = 20) -> dict[str, Any]:
    return mcp_tools.list_collect_results(kind=kind, limit=limit)


@mcp.tool(description="读取允许目录下的 collect_agent 输出 JSON 或 strategy JSON，默认只返回摘要，避免大文件挤占上下文。指令示例：摘要读取 {\"path\": \"output/collect_agent/dev_results/example.json\"}；分页读取资产 {\"path\": \"output/collect_agent/full_results/example.json\", \"view\": \"assets\", \"offset\": 0, \"limit\": 50}；小文件完整读取 {\"path\": \"output/strategy_agent/generated/example.iterated.json\", \"view\": \"full\"}。")
def read_collect_json(path: str, view: str = "summary", offset: int = 0, limit: int = 50) -> dict[str, Any]:
    return mcp_tools.read_collect_json(path=path, view=view, offset=offset, limit=limit)


@mcp.tool(description="对指定 host 补一次确定性探测（DNS/real_ip/alive_probe），把新鲜可达性回填进 collect JSON，写出 *_reverified.json。用于 AI 判为 needs_human / 未探测的资产「自己查→回填」：补探后 200/302/401 且标题有意义可合法升为已确认可达；仍判不了的才落人工。不调用 LLM。指令示例：调用 reverify_hosts，参数 {\"input_path\": \"output/collect_agent/full_results/example.json\", \"hosts\": [\"a.example.com\", \"b.example.com\"]}。")
def reverify_hosts(input_path: str, hosts: list[str]) -> dict[str, Any]:
    return mcp_tools.reverify_hosts(input_path=input_path, hosts=hosts)


def main() -> int:
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
