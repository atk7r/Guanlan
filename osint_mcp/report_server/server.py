"""report_agent MCP server built with the official Python SDK."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from osint_mcp.report_server import tools as mcp_tools


mcp = FastMCP("report-agent-mcp", json_response=True)


@mcp.tool(description="读取 collect_agent 主结果 JSON，并生成 report_agent 报告输出。指令示例：调用 generate_report，参数 {\"input_path\": \"output/collect_agent/full_results/example_2026-05-27_192424.json\"}。")
def generate_report(input_path: str) -> dict[str, Any]:
    return mcp_tools.generate_report(input_path=input_path)


@mcp.tool(description="列出 report_agent 已生成的 Markdown 报告。指令示例：调用 list_reports，参数 {\"limit\": 10}。")
def list_reports(limit: int = 20) -> dict[str, Any]:
    return mcp_tools.list_reports(limit=limit)


@mcp.tool(description="读取 report_agent 输出的 Markdown 报告或 summary JSON。指令示例：调用 read_report，参数 {\"path\": \"output/report_agent/reports/example/report.md\"}。")
def read_report(path: str) -> dict[str, str]:
    return mcp_tools.read_report(path=path)


def main() -> int:
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
