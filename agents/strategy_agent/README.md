# Strategy Agent

`strategy_agent` 是独立策略生成 agent，只负责生成查询意图和测绘平台 query。

## 职责

- 根据目标信息生成 `query_intents`。
- 将 query intent 映射为 FOFA/Quake query task。
- 读取分类策略特征库 hints，补充或加权 query。
- 读取和校验外部 strategy JSON。
- 加载 strategy 相关 skill 文档。

## 不做的事

- 不执行 FOFA/Quake。
- 不执行 DNS、real_ip、alive_probe。
- 不读取 `.env`。
- 不读取采集凭证。
- 不替代 collect-agent。

## 策略流程

```text
target
  -> target_intelligence skill
  -> strategy-memory-agent.retrieve_strategy_hints
  -> query_intelligence skill 生成 query_intents
  -> strategy_reviewer skill 审核 query-only strategy
  -> strategy_agent 校验并保存 strategy
  -> collect-agent 执行 FOFA/Quake
  -> collect-agent 对结果资产统一 DNS / real_ip / alive_probe
```

## 与记忆 agent 的关系

`strategy_memory_agent` 返回的是分类策略特征库 hints。`strategy_agent` 只能把 hints 用于：

- `supplement`：补充 scoped FOFA/Quake query。
- `boost`：提高已有 FOFA/Quake query 的 priority 或 size。
- `downweight`：降低已有 FOFA/Quake query 的 priority 或 size，不能删除基础 query。
- `caution`：写入说明，不改变采集事实。

特征库不能替代基础采集，不能跳过 FOFA/Quake，不能跳过 DNS、real_ip、alive_probe。

## Strategy 输出

```json
{
  "target": "example.edu.cn",
  "query_intents": [],
  "tasks": [
    {
      "collector": "fofa",
      "query": "domain=\"example.edu.cn\"",
      "size": 100,
      "priority": "high"
    },
    {
      "collector": "quake",
      "query": "domain:\"example.edu.cn\"",
      "size": 100,
      "priority": "high"
    }
  ]
}
```

策略文件不包含 `dns`、`real_ip`、`alive_probe` 任务。

## 基础模板格式（Intent-based）

`strategies/` 下每个种类一个模板文件（`generic.json`、`education.json`、`enterprise.json`、`government.json`、`healthcare.json`、`research.json`），使用 intent-based 格式，只存过滤条件，不写采集器专属语法：

```json
{
  "intents": [
    {
      "purpose": "主域名测绘",
      "priority": "high",
      "size": 100,
      "filters": {
        "domain": "{{root_domain}}"
      }
    }
  ]
}
```

`render_strategy_variables` 在变量替换后自动调用 `osint_ai/collectors/query_builder.expand_intents`，将每个 intent 展开为 FOFA 和 Quake task，已有的 `tasks` 字段不受影响（向后兼容）。

新增采集器只需在 `query_builder.py` 用 `@register` 注册一个方言函数，无需修改任何模板文件。
