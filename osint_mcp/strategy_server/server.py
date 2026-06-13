"""strategy_agent MCP server built with the official Python SDK."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from osint_mcp.strategy_server import tools as mcp_tools


mcp = FastMCP("strategy-agent-mcp", json_response=True)


@mcp.tool(description="strategy-agent MCP 健康检查。指令示例：调用 ping，参数 {}。")
def ping() -> dict[str, Any]:
    return mcp_tools.ping()


@mcp.tool(description="生成基础 strategy，只生成 query_intents 和 FOFA/Quake query 任务，不执行采集；DNS、real_ip、alive_probe 由 collect-agent 在采集后统一执行。指令示例：调用 build_strategy，参数 {\"target\": \"example.com\", \"size\": 100}。")
def build_strategy(target: str, size: int = 100) -> dict[str, Any]:
    return mcp_tools.build_strategy(target=target, size=size)


@mcp.tool(description="按目标类型读取基础策略模板并渲染 query_intents 和 FOFA/Quake query；education/university 会使用教育类模板。不执行采集。指令示例：调用 build_strategy_from_template，参数 {\"target\": \"example.edu.cn\", \"target_type\": \"university\", \"size\": 100}。")
def build_strategy_from_template(target: str, target_type: str = "generic", size: int = 100) -> dict[str, Any]:
    return mcp_tools.build_strategy_from_template(target=target, target_type=target_type, size=size)


@mcp.tool(description="校验传入的 strategy 对象，不执行 collector。指令示例：调用 validate_strategy_object，参数 {\"strategy\": {\"target\": \"example.com\", \"tasks\": []}}。")
def validate_strategy_object(strategy: dict[str, Any]) -> dict[str, Any]:
    return mcp_tools.validate_strategy_object(strategy=strategy)


@mcp.tool(description="校验 strategy JSON 文件，不执行 collector。指令示例：调用 validate_strategy_file，参数 {\"path\": \"output/strategy_agent/generated/example.iterated.json\"}。")
def validate_strategy_file(path: str) -> dict[str, Any]:
    return mcp_tools.validate_strategy_file(path=path)


@mcp.tool(description="确定性校验 target_intelligence 输出的 target_profile（结构/类型、confidence∈[0,1]、禁止字段），返回 {valid, errors}，供 agent 输出后自检、不过则按 errors 重生成；不调用 LLM、不执行采集。指令示例：调用 validate_target_profile，参数 {\"profile\": {\"target_name\": \"example.edu.cn\", \"target_type\": \"university\", \"confidence\": 0.8}}。")
def validate_target_profile(profile: dict[str, Any]) -> dict[str, Any]:
    return mcp_tools.validate_target_profile_object(profile=profile)


@mcp.tool(description="确定性校验 query_intelligence 输出的 query_intents（每 intent 必含非空 scope、score 6 维∈[0,1]、platform_mapping 为数组），返回 {valid, errors}，供 agent 输出后自检、不过则按 errors 重生成；不调用 LLM、不执行采集。指令示例：调用 validate_query_intents，参数 {\"query_intents\": {\"query_intents\": [{\"intent\": \"domain_discovery\", \"scope\": {\"domain\": \"example.edu.cn\"}}]}}。")
def validate_query_intents(query_intents: dict[str, Any]) -> dict[str, Any]:
    return mcp_tools.validate_query_intents_object(query_intents=query_intents)


@mcp.tool(description="保存 strategy 对象到 output/strategy_agent/generated 目录，供 collect-agent 后续按 strategy_path 使用；不执行采集。指令示例：调用 save_strategy_object，参数 {\"strategy\": {\"target\": \"example.com\", \"tasks\": []}, \"output_path\": \"output/strategy_agent/generated/example.iterated.json\"}。")
def save_strategy_object(strategy: dict[str, Any], output_path: str | None = None) -> dict[str, Any]:
    return mcp_tools.save_strategy_object(strategy=strategy, output_path=output_path)


@mcp.tool(description="列出 strategy-agent 自带的策略相关 Skill。指令示例：调用 list_skills，参数 {}。")
def list_skills() -> dict[str, Any]:
    return mcp_tools.list_skills()


@mcp.tool(description="读取 strategy-agent 的 Skill 文档和 prompt。指令示例：调用 read_skill，参数 {\"skill_name\": \"query_intelligence\", \"include_prompt\": true}。")
def read_skill(skill_name: str, include_prompt: bool = True) -> dict[str, Any]:
    return mcp_tools.read_skill(skill_name=skill_name, include_prompt=include_prompt)


def main() -> int:
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
