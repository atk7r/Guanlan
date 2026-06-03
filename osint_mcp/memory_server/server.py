"""strategy_memory_agent MCP server built with the official Python SDK."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from osint_mcp.memory_server import tools as mcp_tools


mcp = FastMCP("strategy-memory-agent-mcp", json_response=True)


@mcp.tool(description="strategy-memory-agent MCP 健康检查。指令示例：调用 ping，参数 {}。")
def ping() -> dict[str, Any]:
    return mcp_tools.ping()


@mcp.tool(description="把 strategy-learning-agent 输出的 lessons 合并到对应 target_category 的唯一策略特征库文件；可新增目标类型关键词和字段化特征，也会更新权重、置信度、命中次数和状态。指令示例：调用 remember_lessons，参数 {\"lessons\": [{\"target\": \"example.edu.cn\", \"target_type\": \"education\", \"collector\": \"fofa\", \"pattern\": \"domain\", \"effect\": \"positive\", \"score\": 0.8, \"confidence\": 0.8, \"metrics\": {\"learned_query_terms\": {\"title\": {\"统一身份认证\": 2}}}, \"lesson\": \"教育类认证入口特征有效\"}]}。")
async def remember_lessons(lessons: list[dict[str, Any]], alias_map: dict[str, Any] | None = None) -> dict[str, Any]:
    return await mcp_tools.remember_lessons_async(lessons=lessons, alias_map=alias_map)


@mcp.tool(description="表层归一化的试跑：返回每个 target_category/字段下「代码无法确定性归并的残差新词」+「已有 canonical key」，作为 term_canonicalizer skill 的输入；不落盘。指令示例：调用 propose_canonicalization，参数 {\"lessons\": [...]}（lessons 结构同 remember_lessons）。")
def propose_canonicalization(lessons: list[dict[str, Any]]) -> dict[str, Any]:
    return mcp_tools.propose_canonicalization(lessons=lessons)


@mcp.tool(description="确定性校验 term_canonicalizer skill 输出的 alias_map（嵌套结构 {field:{variant:{canonical,confidence}}}、confidence∈[0,1]、canonical 可为 null），返回 {valid, errors}，供 agent 在 remember_lessons(alias_map=...) 之前自检、不过则按 errors 重生成；不调用 LLM。指令示例：调用 validate_alias_map，参数 {\"alias_map\": {\"title\": {\"统一身份认证\": {\"canonical\": \"统一认证\", \"confidence\": 0.92}}}}。")
def validate_alias_map(alias_map: dict[str, Any]) -> dict[str, Any]:
    return mcp_tools.validate_alias_map_object(alias_map=alias_map)


@mcp.tool(description="从本地分类策略特征库检索 hints，供 strategy-agent 加权和补充 query；支持按 target_category 分类过滤，例如 education、enterprise、government、healthcare、research、generic。指令示例：调用 retrieve_strategy_hints，参数 {\"target_category\": \"education\", \"region\": \"cn\", \"limit\": 10}。")
async def retrieve_strategy_hints(
    target: str | None = None,
    target_type: str | None = None,
    target_category: str | None = None,
    region: str | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    return await mcp_tools.retrieve_strategy_hints_async(
        target=target,
        target_type=target_type,
        target_category=target_category,
        region=region,
        limit=limit,
    )


@mcp.tool(description="不落盘，直接把 lessons 转换为 hints；含 metrics.learned_query_terms 时会生成字段化补充 query。指令示例：调用 hints_from_lesson_data，参数 {\"lessons\": [{\"target\": \"example.edu.cn\", \"target_type\": \"education\", \"collector\": \"fofa\", \"pattern\": \"domain\", \"effect\": \"positive\", \"score\": 0.8, \"confidence\": 0.8, \"metrics\": {\"learned_query_terms\": {\"title\": {\"统一身份认证\": 2}, \"server\": {\"nginx\": 1}, \"path\": {\"cas\": 1}}}, \"lesson\": \"资产特征有效\"}], \"limit\": 10}。")
def hints_from_lesson_data(lessons: list[dict[str, Any]], limit: int = 10) -> dict[str, Any]:
    return mcp_tools.hints_from_lesson_data(lessons=lessons, limit=limit)


@mcp.tool(description="读取某个目标类型的策略特征库文件。默认只返回通用主库（status==active），候选缓冲不返回以省 token；需全量审计传 include_candidates=true。指令示例：调用 get_feature_store，参数 {\"target_category\": \"education\"}。")
def get_feature_store(target_type: str | None = None, target_category: str | None = None, include_candidates: bool = False) -> dict[str, Any]:
    return mcp_tools.get_feature_store(target_type=target_type, target_category=target_category, include_candidates=include_candidates)


@mcp.tool(description="列出本地所有分类策略特征库文件。指令示例：调用 list_feature_stores，参数 {}。")
def list_feature_stores() -> dict[str, Any]:
    return mcp_tools.list_feature_stores()


def main() -> int:
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
