# Strategy Learning Agent

`strategy_learning_agent` 只负责从本轮采集结果中学习策略效果。

## 职责

- 读取 collect JSON payload。
- 调用 AI/skill 生成 learning profile。
- 统计 FOFA/Quake/zerozone/hunter query 的效果。
- 从已确认或高质量资产中学习字段化特征和目标类型关键词。
- 计算 score、effect、confidence。
- 输出 strategy lessons 给 `strategy_memory_agent` 存储。

## 不做的事

- 不执行 FOFA/Quake。
- 不执行 alive_probe。
- 不连接外部记忆库。
- 不修改策略文件。
- 不替代本轮资产判断。

## 输入

```json
{
  "target": "example.edu",
  "target_type": "university",
  "region": "cn",
  "collect_result": {},
  "learning_config": {
    "high_value_keywords": ["由调用方提供"],
    "keyword_candidates": ["由调用方提供"],
    "pattern_markers": ["由调用方提供"],
    "default_pattern": "general_domain_scope",
    "max_learned_keywords": 20
  }
}
```

## AI 自学习配置流程

关键词由 AI/skill 生成，不由代码维护：

```text
target_profile + strategy + memory_hints + collect_summary
  -> learning_profile skill
  -> profile_builder.build_learning_config()
  -> learner.learn_from_collect_result(..., config=learning_config)
  -> strategy lessons
```

`learning_profile` skill 只输出：

```json
{
  "high_value_keywords": [],
  "keyword_candidates": [],
  "pattern_markers": [],
  "default_pattern": "general_domain_scope",
  "max_learned_keywords": 20,
  "source": "ai_skill",
  "rationale": []
}
```

## 输出

```json
{
  "strategy_lessons": []
}
```

## 关键词配置

学习 agent 不内置业务关键词。

- `high_value_keywords`：用于统计本轮 query 命中的高价值候选数量。
- `keyword_candidates`：用于在已确认或高质量资产标题、服务、响应头、banner、组织、协议、端口、主机分段、URL 路径中提取可复用特征。
- `pattern_markers`：用于把 query 聚合到可学习的 pattern。
- 未传配置时，`high_value` 计数为 0，pattern 使用 `general_domain_scope`。

学习到的字段化特征会写入 lesson 的 `metrics.learned_query_terms`，并兼容汇总到 `metrics.learned_keywords`。`strategy_memory_agent` 会把这些特征合并到对应 target_category 的唯一策略特征库文件，再供下一轮 strategy-agent 生成 query_intents 和 FOFA/Quake 补充 query。关键词和特征只用于策略迭代，不能替代 DNS、real_ip、alive_probe 验证。

关键词应来自 `learning_profile` skill、strategy agent、目标画像、用户配置或 memory hints，不能写死在 learner 中。

代码层只做校验和规范化：

- 去重
- 限长
- 限制数量
- 过滤空值
- 不补充业务默认关键词
