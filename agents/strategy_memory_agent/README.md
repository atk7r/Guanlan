# Strategy Memory Agent

`strategy_memory_agent` 只负责本地分类策略特征库的存取，不负责学习，也不替代采集。

学习由 `strategy_learning_agent` 完成；本 agent 接收 lessons，把字段化特征合并到对应 `target_category` 的唯一 lessons 文件，并在下一轮返回 hints。

## 硬规则

- 策略特征库不能替代基础采集。
- 策略特征库只能加权和补充策略。
- 策略特征库不能跳过 FOFA/Quake。
- 策略特征库不能跳过 DNS、real_ip、alive_probe。
- 历史资产不能当成本轮资产。
- 本轮结论只能来自本轮 collector、alive_probe、TLS、WAF 和多源验证。

## 主流程

```text
strategy_learning_agent 输出 lessons
  -> strategy_memory_agent.remember_lessons()
  -> 合并到 output/strategy_memory_agent/strategy_features/<category>-lessons.json
  -> strategy_memory_agent.retrieve_strategy_hints()
  -> strategy_agent 使用 hints 加权和补充 query_intents / FOFA / Quake / zerozone / hunter query
```

## 本地存储

`strategy_memory_agent` 固定使用本地分类 JSON 文件，不读取 `config.ini`。

存储目录：

```text
output/strategy_memory_agent/strategy_features/
```

每个目标类型只有一个策略特征库文件：

```text
education-lessons.json
enterprise-lessons.json
government-lessons.json
healthcare-lessons.json
research-lessons.json
generic-lessons.json
```

每轮写入会更新已有特征，也可以根据 AI 学习结果新增目标类型关键词和字段化特征。

## 分类

- `enterprise`：企业、公司、商业组织
- `education`：大学、学校、教育机构
- `government`：政府、政务、公共机构
- `healthcare`：医院、医疗健康
- `research`：科研院所、实验室
- `generic`：未知或通用目标

`target_type = university` 会自动归入 `education`，`target_type = company` 会自动归入 `enterprise`。

## 可更新内容

- `title`
- `body`
- `banner`
- `server`
- `product`
- `app`
- `header`
- `path`
- `url`
- `port`
- `protocol`
- `cert`
- `org`
- `icp`
- `icon_hash`
- `host`
- `target_type_keywords`

每个特征会维护：

- `weight`
- `confidence`
- `hits`
- `positive_hits`
- `negative_hits`
- `observations`
- `status`: `candidate` / `active` / `suppressed`
- `aliases`：并入该 canonical 的变体词
- `alias_log`：每次并入的出处（`by` = `surface_norm` / `ai`，含时间），可审计

## term 级归一化（合并去重）

合并时同义/变体词会归并到同一 canonical key，分两层：

- **表层（确定性，代码）**：大小写、全角半角、空白、技术字段去版本尾巴/统一分隔符。开关 `[strategy_memory] surface_normalize`（默认 true）。
- **语义（AI，可选）**：`term_canonicalizer` skill 在外部产出 `alias_map`，由 `remember_lessons(alias_map=...)` 消费。开关 `[strategy_memory] semantic_dedup`（默认 false）、阈值 `semantic_dedup_min_confidence`（默认 0.85）。

硬规则：既有 canonical 冻结（不重命名/拆分）；AI 只提议、代码按阈值采纳并落库；不确定宁可不并。

## MCP 工具

- `ping`
- `remember_lessons`（可选 `alias_map`）
- `propose_canonicalization`（表层试跑，返回残差新词 + 既有 canonical，作为 term_canonicalizer skill 输入）
- `retrieve_strategy_hints`
- `hints_from_lesson_data`
- `get_feature_store`
- `list_feature_stores`

## 不写入内容

- 完整资产清单
- HTML/body 全文
- 凭证、`.env`、cookie、token、请求头
- 攻击步骤、payload、绕过方法
