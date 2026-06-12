"""report_agent MCP server built with the official Python SDK."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from osint_mcp.report_server import tools as mcp_tools


mcp = FastMCP("report-agent-mcp", json_response=True)


@mcp.tool(description="读取 collect_agent 主结果 JSON，并生成 report_agent 报告输出；可选传入已校验并保存的资产语义分类 JSON 路径。")
def generate_report(input_path: str, classification_path: str | None = None) -> dict[str, Any]:
    return mcp_tools.generate_report(input_path=input_path, classification_path=classification_path)


@mcp.tool(description="确定性校验 asset_classification skill 输出，返回 {valid, errors}，不调用 LLM。")
def validate_asset_classification(classification: dict[str, Any]) -> dict[str, Any]:
    return mcp_tools.validate_asset_classification_object(classification=classification)


@mcp.tool(description="校验并保存资产语义分类 JSON 到 output/report_agent/<target>/classification.json（覆盖，不留历史）。")
def save_asset_classification(target: str, classification: dict[str, Any], run_id: str | None = None) -> dict[str, Any]:
    return mcp_tools.save_asset_classification(target=target, classification=classification, run_id=run_id)


@mcp.tool(description="确定性校验 recon.json（AI 可读测绘结果/攻击面清单）结构，返回 {valid, errors}，不调用 LLM。供 AI 渗透 agent 读取前自检。")
def validate_recon(recon: dict[str, Any]) -> dict[str, Any]:
    return mcp_tools.validate_recon_object(recon=recon)


@mcp.tool(description="列出 report_agent 已生成的 Markdown / HTML 报告。指令示例：调用 list_reports，参数 {\"limit\": 10}。")
def list_reports(limit: int = 20) -> dict[str, Any]:
    return mcp_tools.list_reports(limit=limit)


@mcp.tool(description="读取 report_agent 输出的 Markdown 报告或 summary JSON。指令示例：调用 read_report，参数 {\"path\": \"output/report_agent/example.com/report.md\"}。")
def read_report(path: str) -> dict[str, str]:
    return mcp_tools.read_report(path=path)


def main() -> int:
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
