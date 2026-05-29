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
  -> strategy_agent 使用 hints 加权和补充 query_intents / FOFA / Quake query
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

## MCP 工具

- `ping`
- `remember_lessons`
- `retrieve_strategy_hints`
- `hints_from_lesson_data`
- `get_feature_store`
- `list_feature_stores`

## 不写入内容

- 完整资产清单
- HTML/body 全文
- 凭证、`.env`、cookie、token、请求头
- 攻击步骤、payload、绕过方法
