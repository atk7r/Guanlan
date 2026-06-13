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

`asset_map.html` 已取消「高/低价值」资产划分：不再渲染高价值清单，资产按业务类目卡片 + 第三方/旁站区块平铺，叠加可达性状态图标（✅已确认可达 / 🟡待验证 / ⛔低质量），价值高低由人工判断。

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
- `validate_strategy_object`
- `validate_strategy_file`
- `validate_target_profile`
- `validate_query_intents`
- `save_strategy_object`
- `list_skills`
- `read_skill`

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

`run_collect` 只负责采集，不依赖历史经验。collect-agent 先执行 FOFA/Quake/0.zone/Hunter 测绘 query，再把四平台结果合规化为统一 Asset，按 `canonical_key` 合并并按唯一资产截断 `max_assets`，最后统一执行 DNS、real_ip、alive_probe 验证。策略模板只用于补充 FOFA/Quake query，不包含 DNS、real_ip、alive_probe 任务。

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
{"target": "example.edu.cn", "target_type": "university", "size": 100}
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

- `tls_error = san_mismatch`：证书不匹配，归低质量。
- `tls_error = expired`：证书过期，降低可信度。
- `tls_error = self_signed`：自签名，降低可信度。
- `WAF` 标签：WAF 拦截，待验证，不等同噪音。
- `待验证` 标签：需要二次确认。
- `噪音资产` 标签：低质量资产。
- `verified_by` 或 `merged_sources` 包含 `alive_probe`，且状态码为 `200/302/401`、标题有意义：已确认可达。
- full 模式会自动对所有可探测资产做 `alive_probe` 验证；登录、SSO、认证、VPN、管理、系统、groupware 等候选只影响优先顺序。
- `metadata.alive_probe_attempted = true`：已尝试验证；如果没有 alive_probe 成功来源，仍不能视为已确认可达。

报告分层（确定性可达性，与 AI 业务语义分类正交）：

- 已确认可达
- 待验证
- 低质量

已取消「高/低价值」资产划分：资产按业务类目 + 归属平铺，价值由人工判断。SSO/VPN/Admin 等仍是业务语义类目，不构成价值高低分层。

## 禁止事项

- 禁止传 `mode`。
- 禁止调用 `run_dev_collect` 或 `run_full_collect`。
- 禁止英文过程说明。
- 禁止跳过 `check_env`。
- 禁止读取 `.env`。
- 禁止泄露完整 Secret。
