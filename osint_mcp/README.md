# OSINT AI MCP 使用流程

本目录包含官方 MCP Python SDK 版本 server。Claude Code 必须优先遵守根目录 `CLAUDE_MCP.md`。

## 注册

```json
{
  "mcpServers": {
    "collect-agent": {
      "command": "python",
      "args": ["-m", "osint_mcp.collect_server.server"],
      "cwd": "/path/to/osint_ai"
    },
    "report-agent": {
      "command": "python",
      "args": ["-m", "osint_mcp.report_server.server"],
      "cwd": "/path/to/osint_ai"
    },
    "strategy-agent": {
      "command": "python",
      "args": ["-m", "osint_mcp.strategy_server.server"],
      "cwd": "/path/to/osint_ai"
    },
    "strategy-learning-agent": {
      "command": "python",
      "args": ["-m", "osint_mcp.learning_server.server"],
      "cwd": "/path/to/osint_ai"
    },
    "strategy-memory-agent": {
      "command": "python",
      "args": ["-m", "osint_mcp.memory_server.server"],
      "cwd": "/path/to/osint_ai"
    }
  }
}
```

## 模式

MCP 不接收 `mode`。采集模式来自：

```ini
[collect_agent]
dev = true
```

## collect-agent 工具

- `ping`
- `check_env`
- `validate_strategy`
- `run_collect`
- `run_batch_import`
- `list_collect_results`
- `read_collect_json`

## report-agent 工具

- `generate_report`
- `validate_asset_classification`
- `save_asset_classification`
- `list_reports`
- `read_report`

`generate_report` 输入为 collect JSON 路径，可选传入已保存的 `classification_path`。full 报告会同步生成：

- Markdown 报告：`report.md`
- 单文件 HTML 资产图：`asset_map.html`
- 摘要：`summary.json`

`asset_map.html` 的高价值资产清单按归属分成 `本校/本单位资产` 与 `第三方/旁站·非本单位`。资产后面的括号只显示种类标签，例如 `VPN`、`SSO`、`OA`、`邮件`、`真实IP`、`管理端口`；归属不要写在资产后面。清单内部按种类排序。

`list_reports` / `read_report` 支持读取 report-agent 输出目录下的 `.md`、`.json`、`.html` 文件。

资产语义分类推荐调用顺序：

```text
asset_classification skill
  -> validate_asset_classification
  -> save_asset_classification
  -> generate_report(input_path, classification_path)
```

如果只需要通用可视化模板，可使用项目根目录 `asset-mapping-viz/` Skill：按 references 生成 data JSON，再套用 `assets/template.html`。生成 data 时，`desc` 写业务种类，不写 `本校资产`、`第三方旁站`、`非本校` 这类归属词。

## strategy-agent 工具

- `ping`
- `build_strategy`
- `build_strategy_from_template`
- `build_strategy_with_hints`
- `build_strategy_from_memory`
- `build_and_save_strategy_from_memory`
- `apply_memory_hints`
- `validate_strategy_object`
- `validate_strategy_file`
- `save_strategy_object`
- `list_skills`
- `read_skill`

## strategy-learning-agent 工具

- `ping`
- `build_learning_profile`
- `learn_from_collect_json`
- `learn_and_remember_from_collect_json`
- `learn_from_collect_data`

## strategy-memory-agent 工具

- `ping`
- `remember_lessons`
- `retrieve_strategy_hints`
- `hints_from_lesson_data`
- `get_feature_store`
- `list_feature_stores`

## 策略记忆后端

`strategy-memory-agent` 固定使用本地分类策略特征库，不读取 `config.ini`。

存储目录：

```text
output/strategy_memory_agent/strategy_features/
```

每个 `target_category` 只有一个策略特征库文件，例如：

```text
education-lessons.json
enterprise-lessons.json
government-lessons.json
```

每轮 lesson 写入会合并到对应分类文件。memory-agent 可以根据 AI 学习结果新增目标类型关键词和字段化特征，也会更新权重、置信度、命中次数和状态。记忆库只能用于策略加权和补充，不能替代本轮采集、测活和验证。

分类规则：

- `enterprise`：企业、公司、商业组织
- `education`：大学、学校、教育机构
- `government`：政府、政务、公共机构
- `healthcare`：医院、医疗健康
- `research`：科研院所、实验室
- `generic`：未知或通用目标

`target_type = university` 会自动归入 `education`，`target_type = company` 会自动归入 `enterprise`。检索时可直接传 `target_category`。

## 标准流程

```text
check_env
  -> validate_strategy
  -> run_collect
  -> list_collect_results
  -> read_collect_json
  -> generate_report
  -> read_report
```

`run_collect` 只负责采集，不读取 memory、不学习 lessons、不写入策略记忆。策略学习和记忆模块必须与 collect workflow 隔离。

## 策略迭代 MCP 流程

```text
strategy-memory-agent.retrieve_strategy_hints
  -> strategy-agent.build_and_save_strategy_from_memory
  -> collect-agent.validate_strategy
  -> collect-agent.run_collect
  -> collect-agent.read_collect_json(view=summary/assets)
  -> strategy-learning-agent.learn_and_remember_from_collect_json
```

注意：

- strategy-memory-agent 只保存和检索本地 lessons，不能替代本轮采集。
- strategy-learning-agent 可直接读取 dev/full JSON 生成 lessons，并写入本地记忆；不直接执行 collector。
- strategy-learning-agent 不只学习 FOFA/Quake 语句效果，还会把已确认或高质量资产中的标题、服务、响应头、banner、组织、协议、端口、主机分段、URL 路径等特征写入 `metrics.learned_query_terms`。
- strategy-memory-agent 会把这些字段化特征转换为下一轮 FOFA/Quake query 补充，不只生成 `title` 字段查询，也会使用 `server`、`header`、`path/url`、`port`、`protocol` 等字段。
- strategy-agent 在生成策略阶段读取本地记忆，生成迭代策略文件；不执行 collector。
- collect-agent 先执行 FOFA/Quake/0.zone/Hunter 测绘 query，再把四平台结果合规化为统一 Asset，按 `canonical_key` 合并并按唯一资产截断 `max_assets`，最后统一执行 DNS、real_ip、alive_probe 验证。
- 策略模板只用于补充 FOFA/Quake query，不包含 DNS、real_ip、alive_probe 任务。
- dev 和 full 模式都不会自动学习或写回 lessons；需要调用独立 learning/memory 流程更新策略记忆。

## 参数示例

```json
{"refresh": false}
```

```json
{"target": "example.com", "strategy_path": "output/strategy_agent/generated/example.com.iterated.json"}
```

```json
{"target": "example.com", "target_type": "education"}
```

```json
{"kind": "dev", "limit": 10}
```

```json
{"path": "output/collect_agent/full_results/example.json"}
```

```json
{"path": "output/collect_agent/full_results/example.json", "view": "assets", "offset": 0, "limit": 50}
```

```json
{"input_path": "output/collect_agent/full_results/example.json"}
```

```json
{"target": "example.com", "size": 100}
```

```json
{"target": "example.com", "size": 100, "hints": [{"type": "supplement", "collector": "fofa", "query_template": "domain=\"{target}\" && title=\"SSO\"", "reason": "AI 学习生成", "weight": 0.8}]}
```

```json
{"strategy": {"target": "example.com", "tasks": []}, "hints": [{"type": "caution", "reason": "单源结果必须测活", "weight": 0.9}]}
```

```json
{"ai_profile": {"high_value_keywords": ["由AI生成"], "pattern_markers": ["由AI生成"], "source": "ai_skill"}}
```

```json
{"target": "example.com", "target_type": "generic", "collect_result_path": "output/collect_agent/full_results/example.json", "learning_config": {"high_value_keywords": [], "pattern_markers": []}}
```

```json
{"target_type": "generic", "limit": 10}
```

```json
{}
```

## read_collect_json 视图

`read_collect_json` 默认返回摘要，避免大 JSON 挤占 Claude Code 主上下文。完整数据仍保存在磁盘文件中。

- `view = "summary"`：默认，返回目标、模式、summary、资产数量、来源统计、TLS/WAF/标签统计。
- `view = "assets"`：分页返回压缩后的资产字段，支持 `offset` 和 `limit`。
- `view = "errors"`：分页返回错误列表。
- `view = "tasks"`：分页返回任务列表。
- `view = "full"`：仅小文件直接返回完整 JSON；大文件会提示改用分页视图。

## 结果解释

- `tls_error = san_mismatch`：证书不匹配，低质量，不列高价值入口。
- `tls_error = expired`：证书过期，降低可信度。
- `tls_error = self_signed`：自签名，降低可信度。
- `WAF` 标签：WAF 拦截，待验证，不等同噪音。
- `待验证` 标签：需要二次确认。
- `噪音资产` 标签：低质量资产。
- `verified_by` 或 `merged_sources` 包含 `alive_probe`，且状态码为 `200/302/401`、标题有意义：已确认可达。
- full 模式会自动对所有可探测资产做 `alive_probe` 验证；登录、SSO、认证、VPN、管理、系统、groupware 等候选只影响优先顺序。
- `metadata.alive_probe_attempted = true`：已尝试验证；如果没有 alive_probe 成功来源，仍不能视为已确认可达。

报告分层：

- 已确认可达
- 待验证
- 低质量

高价值入口只来自“已确认可达”。

高价值入口解释规则：

- `Login`、`登录`、`SSO`、`CAS`、`认证`：alive_probe 确认后才可列为高价值入口。
- `VPN`、`集团ware`、`groupware`、`管理`、`Admin`、`系统`：alive_probe 确认后作为中高优先级入口。
- FOFA/Quake 单源即使命中上述关键词，也只能是待验证候选。

## 禁止事项

- 禁止传 `mode`。
- 禁止调用 `run_dev_collect` 或 `run_full_collect`。
- 禁止英文过程说明。
- 禁止跳过 `check_env`。
- 禁止读取 `.env`。
- 禁止泄露完整 Secret。
