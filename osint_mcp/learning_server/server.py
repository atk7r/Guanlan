"""strategy_learning_agent MCP server built with the official Python SDK."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from osint_mcp.learning_server import tools as mcp_tools


mcp = FastMCP("strategy-learning-agent-mcp", json_response=True)


@mcp.tool(description="strategy-learning-agent MCP 健康检查。指令示例：调用 ping，参数 {}。")
def ping() -> dict[str, Any]:
    return mcp_tools.ping()


@mcp.tool(description="规范化 AI/Skill 生成的 learning profile，不内置业务关键词；支持 keyword_candidates，用于后续从已验证资产中学习关键词。指令示例：调用 build_learning_profile，参数 {\"ai_profile\": {\"high_value_keywords\": [\"统一身份认证\"], \"keyword_candidates\": [\"图书馆\", \"教务\"], \"pattern_markers\": [\"domain\"]}}。")
def build_learning_profile(ai_profile: dict[str, Any]) -> dict[str, Any]:
    return mcp_tools.build_learning_profile(ai_profile=ai_profile)


@mcp.tool(description="确定性校验 learning_profile skill 输出（字段类型、max_learned_keywords∈[1,50]、禁止字段），返回 {valid, errors}，供 agent 输出后自检、不过则按 errors 重生成；不调用 LLM。指令示例：调用 validate_learning_profile，参数 {\"profile\": {\"high_value_keywords\": [\"统一身份认证\"], \"max_learned_keywords\": 20}}。")
def validate_learning_profile(profile: dict[str, Any]) -> dict[str, Any]:
    return mcp_tools.validate_learning_profile_object(profile=profile)


@mcp.tool(description="从 dev/full collect JSON 文件学习 FOFA/Quake 策略效果和已验证资产关键词，输出 lessons，但不写入记忆库。指令示例：调用 learn_from_collect_json，参数 {\"target\": \"example.edu.cn\", \"target_type\": \"education\", \"collect_result_path\": \"output/collect_agent/dev_results/example.json\", \"learning_config\": {\"keyword_candidates\": [\"统一身份认证\", \"图书馆\"], \"pattern_markers\": [\"domain\"]}}。")
def learn_from_collect_json(
    target: str,
    target_type: str,
    collect_result_path: str,
    region: str | None = None,
    learning_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return mcp_tools.learn_from_collect_json(
        target=target,
        target_type=target_type,
        collect_result_path=collect_result_path,
        region=region,
        learning_config=learning_config,
    )


@mcp.tool(description="从 dev/full collect JSON 文件学习策略效果和字段化特征，并立即合并到对应 target_category 的唯一策略特征库；不影响 collect workflow。指令示例：调用 learn_and_remember_from_collect_json，参数 {\"target\": \"example.edu.cn\", \"target_type\": \"education\", \"collect_result_path\": \"output/collect_agent/dev_results/example.json\", \"learning_config\": {\"keyword_candidates\": [\"统一身份认证\", \"图书馆\"], \"pattern_markers\": [\"domain\"]}}。")
def learn_and_remember_from_collect_json(
    target: str,
    target_type: str,
    collect_result_path: str,
    region: str | None = None,
    learning_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return mcp_tools.learn_and_remember_from_collect_json(
        target=target,
        target_type=target_type,
        collect_result_path=collect_result_path,
        region=region,
        learning_config=learning_config,
    )


@mcp.tool(description="读取 collect JSON 生成 lessons，并返回需要 AI 语义去重的残差词（表层归一化无法折叠的新词 + 既有 canonical），不写记忆。AI 残并流程第 1 步，配合 term_canonicalizer skill 与 remember_lessons(alias_map=...)。指令示例：调用 learn_and_propose_from_collect_json，参数 {\"target\": \"example.edu.cn\", \"target_type\": \"education\", \"collect_result_path\": \"output/collect_agent/dev_results/example.json\"}。")
def learn_and_propose_from_collect_json(
    target: str,
    target_type: str,
    collect_result_path: str,
    region: str | None = None,
    learning_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return mcp_tools.learn_and_propose_from_collect_json(
        target=target,
        target_type=target_type,
        collect_result_path=collect_result_path,
        region=region,
        learning_config=learning_config,
    )


@mcp.tool(description="从传入的 collect JSON 对象学习 FOFA/Quake 策略效果和关键词，输出 lessons，但不写入记忆库。指令示例：调用 learn_from_collect_data，参数 {\"target\": \"example.edu.cn\", \"target_type\": \"education\", \"collect_result\": {\"assets\": []}, \"learning_config\": {\"keyword_candidates\": [\"统一身份认证\"]}}。")
def learn_from_collect_data(
    target: str,
    target_type: str,
    collect_result: dict[str, Any],
    region: str | None = None,
    learning_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return mcp_tools.learn_from_collect_data(
        target=target,
        target_type=target_type,
        collect_result=collect_result,
        region=region,
        learning_config=learning_config,
    )


def main() -> int:
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
