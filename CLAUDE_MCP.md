# Claude Code MCP 强制执行规范

Claude Code 使用本项目 MCP 时，必须全程中文，并严格按本文档流程执行。

## 强制规则

- 必须中文说明、中文状态更新、中文总结。
- 每次调用 MCP 工具前，必须说明：步骤编号、server、工具名、输入参数、预期输出。
- 每次 MCP 返回后，必须说明：是否成功、关键输出、下一步。
- 不允许跳过 `check_env`。
- 不允许传 `mode`。
- 不允许调用不存在的 `run_dev_collect`、`run_full_collect`。
- 不读取 `.env`。
- 不输出完整 Secret。
- collect MCP 不生成报告；需要报告时调用 report MCP。

## 模式规则

采集模式只由 `apps/config/config.ini` 控制：

```ini
[collect_agent]
dev = true
```

- `true`：自动 dev。
- `false`：自动 full。

## 单目标 MCP 流程

### 步骤 1：环境检查

调用：

```text
collect-agent.check_env
```

参数：

```json
{"refresh": false}
```

调用前中文说明模板：

```text
步骤 1：调用 collect-agent 的 check_env，读取运行环境缓存，确认依赖、输出目录和采集凭证配置状态。
输入参数：{"refresh": false}
预期输出：脱敏后的环境摘要。
```

### 步骤 2：策略校验

如果用户提供 strategy，必须先调用：

```text
collect-agent.validate_strategy
```

参数：

```json
{"strategy_path": "output/strategy_agent/generated/example.com.iterated.json"}
```

如果用户未提供 strategy，必须中文说明：

```text
用户未提供 strategy_path。run_collect 会按项目规则处理：按 target_type 读取 strategies/<种类>.json 种类模板（默认 generic，未知种类回退 generic），模板缺失时使用内置规则。
```

### 步骤 3：执行采集

有 strategy：

```text
collect-agent.run_collect
```

```json
{"target": "example.com", "strategy_path": "output/strategy_agent/generated/example.com.iterated.json"}
```

无 strategy（按种类模板，可选传 target_type）：

```json
{"target": "example.com", "target_type": "education"}
```

策略学习和记忆模块与 collect workflow 隔离。`run_collect` 只执行采集，不自动读取 memory、不自动学习、不自动写入 lessons。

如需使用历史经验，必须在策略生成阶段读取策略记忆并生成迭代策略文件：

```text
strategy-agent.build_and_save_strategy_from_memory
  -> collect-agent.validate_strategy
  -> collect-agent.run_collect
```

采集完成后，如果需要把本轮 dev/full JSON 纳入学习，调用：

```text
strategy-learning-agent.learn_and_remember_from_collect_json
```

该工具只读取 `output/collect_agent` 下的 JSON，生成 lessons 并合并到对应 target_category 的本地策略特征库；不影响 collect workflow。

策略学习必须同时关注 query 效果和关键词效果：

- `learning_config.keyword_candidates` 由 AI/Skill、目标画像、历史 hints 或用户输入生成，代码不维护固定业务关键词表。
- learning agent 会把已确认或高质量资产中的有效特征写入 `metrics.learned_query_terms`，并兼容汇总到 `metrics.learned_keywords`。
- memory agent 会把 `metrics.learned_query_terms` 合并到分类唯一策略特征库，例如 `education-lessons.json`，并转换为下一轮 FOFA/Quake 的字段化补充 query；不只限于 `title`，还包括 `server`、`header`、`body/banner`、`url/path`、`port`、`protocol`、`host` 等。
- memory agent 每轮可以新增目标类型关键词和字段化特征，也会更新权重、置信度、命中次数和状态；不能保存资产清单。
- 这些关键词只能用于策略补充，不能直接证明资产可达或高价值。

#### 可选：AI 语义去重（term 级残并）

策略特征库合并时，代码会先做确定性表层归一化（大小写、全角半角、版本尾巴、分隔符）。
对于代码无法判断的语义同义词（如 `统一认证` vs `统一身份认证`），按以下流程交给 AI：

```text
strategy-learning-agent.learn_and_propose_from_collect_json
  -> term_canonicalizer skill（读取返回的 canonicalization.categories，输出 alias_map）
  -> strategy-memory-agent.remember_lessons（参数带 alias_map）
```

- 第 1 步返回 `lessons` 和 `canonicalization`（每个分类/字段下的残差新词 + 既有 canonical）。
- 第 2 步用 `term_canonicalizer` skill 只对残差词判断同义，输出 `{category:{field:{variant:{canonical,confidence}}}}`。
- 第 3 步把 `alias_map` 传给 `remember_lessons`；只有 `apps/config/config.ini` 的
  `[strategy_memory] semantic_dedup = true` 时才生效，且只采纳 `confidence >= semantic_dedup_min_confidence`（默认 0.85）的映射。
- 既有 canonical 冻结，AI 只能把新词挂到既有 key 或引入新 key；不确定必须给 `null`（保持独立）。
- 不需要 AI 去重时，继续用 `learn_and_remember_from_collect_json` 一步完成（只做表层归一化）。

### 步骤 4：读取采集结果

列出 dev：

```text
collect-agent.list_collect_results
```

```json
{"kind": "dev", "limit": 10}
```

列出 full：

```json
{"kind": "full", "limit": 10}
```

读取 JSON：

```text
collect-agent.read_collect_json
```

默认只读取摘要，避免大 JSON 挤占主上下文：

```json
{"path": "output/collect_agent/dev_results/example.json"}
```

分页读取资产：

```json
{"path": "output/collect_agent/full_results/example.json", "view": "assets", "offset": 0, "limit": 50}
```

读取错误或任务：

```json
{"path": "output/collect_agent/full_results/example.json", "view": "errors", "offset": 0, "limit": 50}
```

```json
{"path": "output/collect_agent/full_results/example.json", "view": "tasks", "offset": 0, "limit": 50}
```

只有小文件才使用完整读取：

```json
{"path": "output/strategy_agent/generated/example.iterated.json", "view": "full"}
```

如果 `view=full` 遇到大文件，工具会拒绝直接返回完整正文，并提示改用分页视图；这不代表数据丢失，完整数据仍保存在返回的 `path` 对应 JSON 文件中。

### 步骤 5：解释采集结果

Claude Code 必须关注：

- `tls_summary`
- 每个资产的 `tls_error`
- 每个资产的 `tags`
- 每个资产的 `confidence`
- 是否有 `WAF`、`待验证`、`噪音资产`

解释规则：

- `证书不匹配`：不能直接作为高价值入口。
- `WAF`：不是噪音，属于待验证资产。
- FOFA/Quake 单源：属于待验证，不能等同已确认可达。
- alive_probe 200/302/401 且标题有意义：可作为已确认可达。
- dev/full 模式必须理解为“先执行 FOFA/Quake query，再对进入本轮结果集的所有资产尝试 DNS、real_ip、alive_probe 验证”。
- 策略模板只用于补充 FOFA/Quake query，不能把 DNS、real_ip、alive_probe 写进模板。
- `metadata.alive_probe_attempted = true` 表示已经尝试验证；如果没有 alive_probe 成功来源，仍然只能按待验证或低质量解释。
- 如果 `verified_by` 或 `merged_sources` 包含 `alive_probe`，并且状态码为 `200/302/401`、标题有意义，必须按“已确认可达”解释，不能继续说成“待验证”。
- `Login`、`登录`、`SSO`、`CAS`、`认证`：只有在 alive_probe 确认后才能归入高价值入口。
- `VPN`、`集团ware`、`groupware`、`管理`、`Admin`、`系统`：alive_probe 确认后按中高优先级入口说明；未确认时只能说“待验证”。

### 步骤 6：生成报告

只有需要报告时调用：

```text
report-agent.generate_report
```

```json
{"input_path": "output/collect_agent/full_results/example.json"}
```

读取报告：

```text
report-agent.read_report
```

```json
{"path": "output/report_agent/reports/example/report.md"}
```

## 批量 MCP 流程

环境检查后调用：

```text
collect-agent.run_batch_import
```

```json
{"input_file": "targets.txt"}
```

读取 batch：

```json
{"kind": "batch", "limit": 10}
```

## 报告阅读规则

报告分为三层：

- 已确认可达：优先关注，可进入高价值入口判断。
- 待验证：需要人工或二次证据确认。
- 低质量：默认不作为决策依据。

高价值入口章节只包含已确认可达资产。

如果报告中“高价值入口”为空，但“待验证”里有 SSO/VPN/管理/系统等关键词，Claude Code 必须明确说明：这些资产未被 alive_probe 确认可达，当前只能作为待验证候选，不得手动提升为高价值入口。

表格字段：

- `verified_by`：确认来源。
- `tls_status`：TLS 状态。
- `状态码`
- `标题`
- `可信度`

## 禁止事项

- 禁止英文过程说明。
- 禁止传 `mode`。
- 禁止手动把 FOFA/Quake 单源结果说成“已确认可达”。
- 禁止把 WAF 403 直接说成噪音。
- 禁止把证书不匹配资产列为高价值入口。
- 禁止跳过 `check_env`。
- 禁止读取 `.env`。
- 禁止泄露完整 Secret。
