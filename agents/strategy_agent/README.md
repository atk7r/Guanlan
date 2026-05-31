# Strategy Agent

`strategy_agent` 是独立策略生成 agent，只负责生成查询意图和测绘平台 query。

## 职责

- 根据目标信息生成 `query_intents`。
- 将 query intent 映射为 FOFA/Quake/zerozone/hunter query task。
- 读取分类策略特征库 hints，补充或加权 query。
- 读取和校验外部 strategy JSON。
- 加载 strategy 相关 skill 文档。

## 不做的事

- 不执行 FOFA/Quake/zerozone/hunter。
- 不执行 DNS、real_ip、alive_probe。
- 不读取 `.env`。
- 不读取采集凭证。
- 不替代 collect-agent。

## 策略流程（专家组工作流，两条入口）

策略生成由 AI skill 专家组（生成 / 审核 / 补充）驱动，由 agent 编排现有 skill 与 MCP 工具，不写新代码、不触采集代码。专家组角色映射：

- 生成（意图）：`query_intelligence` skill 设计抽象 `query_intents`（查什么、scope、信号、评分）。
- 生成（query）：`query_generation` skill 把 intents 翻成最终可执行的 FOFA/Quake/0.zone/Hunter query 字符串，**query 全部由 AI 按平台语法生成**。
- 补充：`query_intelligence` 的 Category Feature Analyst，折入 `retrieve_strategy_hints` 的记忆特征与 base 策略中的高价值特征。
- 审核：`strategy_reviewer` skill（含 Query Quality Reviewer / Noise and Cost Reviewer），校验语法、scope、去重、size。

query 由 AI 生成（不再由代码 `query_builder` 构造）；`query_builder` 降级为两个用途：失败兜底的确定性 query，以及语法 linter 的字段白名单来源。收口与兜底都用已有的确定性工具，专家组失败时回退，保证策略可用。

### 流 1｜无策略：专家组从头生成

```text
target
  -> target_intelligence skill            # 目标画像 target_profile
  -> retrieve_strategy_hints              # 记忆特征库 memory_hints
  -> query_intelligence(base_strategy 为空)            # 生成 query_intents + 补充
  -> query_generation({target, scope, query_intents}) # AI 生成各平台 query 字符串
  -> strategy_reviewer({target_profile, strategy})     # 审核（语法/scope/去重/size）
  -> validate_strategy_object             # 收口校验；失败 -> 兜底 build_strategy_from_template
  -> save_strategy_object                 # 写 output/strategy_agent/generated/
  -> collect-agent.run_collect(strategy_path=...)
  -> collect-agent 对结果资产统一 DNS / real_ip / alive_probe
```

### 流 2｜有记忆策略：专家组在其上优化

```text
target
  -> target_intelligence skill
  -> build_strategy_from_memory           # 记忆策略 = base_strategy（模板 + 记忆 hints）
  -> query_intelligence(mode=optimize, base_strategy=记忆策略)          # 在 base 上优化 intents + 补充
  -> query_generation({target, scope, query_intents}) # AI 生成各平台 query 字符串
  -> strategy_reviewer({target_profile, strategy})     # 审核（语法/scope/去重/size）
  -> validate_strategy_object             # 收口校验；失败 -> 兜底 用 base_strategy 本身
  -> save_strategy_object
  -> collect-agent.run_collect(strategy_path=...)
  -> collect-agent 对结果资产统一 DNS / real_ip / alive_probe
```

### 兜底规则

- 专家组任一步失败、输出非法 JSON、或通不过 `validate_strategy_object`（含 dns/real_ip/无 scope 等）时回退：
  - 流 1 回退 `build_strategy_from_template`（种类模板，最终保底 `generate_tasks`）。
  - 流 2 回退 `base_strategy` 本身（记忆策略原样使用）。
- 兜底只告警，不中断；采集始终拿到一份合法的 query-only 策略。
- 策略生成全程不需要任何密钥；FOFA/Quake/zerozone/hunter 凭证只在 collect-agent 采集阶段由代码使用。

## 与记忆 agent 的关系

`strategy_memory_agent` 返回的是分类策略特征库 hints。`strategy_agent` 只能把 hints 用于：

- `supplement`：补充 scoped FOFA/Quake/zerozone/hunter query。
- `boost`：提高已有 FOFA/Quake/zerozone/hunter query 的 priority 或 size。
- `downweight`：降低已有 FOFA/Quake/zerozone/hunter query 的 priority 或 size，不能删除基础 query。
- `caution`：写入说明，不改变采集事实。

特征库不能替代基础采集，不能跳过默认映射平台采集，不能跳过 DNS、real_ip、alive_probe。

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

`render_strategy_variables` 在变量替换后自动调用 `osint_ai/collectors/query_builder.expand_intents`，将每个 intent 展开为采集任务，已有的 `tasks` 字段不受影响（向后兼容）。默认展开源由 `default_intent_collectors()` 按环境动态决定：始终包含 FOFA / Quake；当配置了 `ZEROZONE_KEY_ID` 时追加 zerozone（0.zone）；当配置了奇安信鹰图 / Hunter key 时追加 hunter。未配对应 key 则不展开对应任务，避免产生注定被跳过的任务。显式传入 `collectors` 时按指定列表展开，不受环境影响。

新增采集器只需在 `query_builder.py` 用 `@register` 注册一个方言函数，无需修改任何模板文件。

## ZeroZone default source policy

- `render_strategy_variables()` and `strategy_generator.generate_tasks()` now share the same collector policy.
- Without `ZEROZONE_KEY_ID` and a 奇安信鹰图 / Hunter key, deterministic fallback expansion is `fofa + quake`.
- With `ZEROZONE_KEY_ID`, deterministic fallback expansion appends `zerozone`.
- With a 奇安信鹰图 / Hunter key, deterministic fallback expansion appends `hunter`.
- `HINT_COLLECTORS` includes `zerozone` and `hunter`, so memory hints may supplement or weight those query tasks as part of the query-only strategy layer.
