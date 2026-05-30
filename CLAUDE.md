# Claude Code 使用说明

采集模式由 `apps/config/config.ini` 自动决定：

- `collect_agent.dev = true`：自动 dev。
- `collect_agent.dev = false`：自动 full。

不要在命令或 MCP 参数中传入 mode。

## 普通 CLI 流程

环境检查：

```bash
python main.py --check-env
```

单目标采集（不传 strategy 时按 target_type 读 `strategies/<种类>.json` 模板，默认 generic）：

```bash
python main.py --target <target>
python main.py --target <target> --target-type education
```

有显式 strategy 时（已展开的 tasks）：

```bash
python main.py --target <target> --strategy output/strategy_agent/generated/<target>.iterated.json
```

批量采集：

```bash
python main.py --input-file targets.txt
```

## MCP 调用流程

MCP 已按 agent 拆分：

- collect MCP：`python -m osint_mcp.collect_server.server`
- report MCP：`python -m osint_mcp.report_server.server`

推荐调用顺序：

```text
collect-agent.check_env
  |
  v
collect-agent.validate_strategy
  |
  v
collect-agent.run_collect
  |
  v
collect-agent.read_collect_json
  |
  v
report-agent.generate_report
  |
  v
report-agent.read_report
```

示例：

```json
{"target": "example.com", "target_type": "education"}
```

```json
{"target": "example.com", "strategy_path": "output/strategy_agent/generated/example.com.iterated.json"}
```

## 必须遵守

- 每次调用前用中文说明：步骤编号、调用对象、输入、预期输出。
- 用户只给目标时，不手动决定 dev/full，必须交给 config.ini。
- dev/full 模式会先执行 FOFA/Quake query，再对进入本轮结果集的所有资产做 DNS、real_ip、alive_probe 验证。
- `strategies/<种类>.json` 种类模板和显式 strategy 只用于 FOFA/Quake query 补充，不应包含 DNS、real_ip、alive_probe 任务。
- `strategies/` 下每个种类只有一个模板文件（generic/education/enterprise/government/healthcare/research）；不传 `--strategy`/`strategy_path` 时按 target_type 自动选用，未知种类回退 generic。
- FOFA/Quake 单源资产只能说“待验证”；只有 `verified_by` 或 `merged_sources` 包含 `alive_probe`，且状态码为 `200/302/401`、标题有意义时，才能说“已确认可达”。
- `metadata.alive_probe_attempted = true` 表示已尝试验证；如果没有 alive_probe 成功来源，仍不能说成“已确认可达”。
- 高价值入口只从“已确认可达”里筛选；未确认的 SSO/VPN/管理/系统候选不得手动提升。
- `read_collect_json` 默认使用摘要视图；查看资产必须用 `view="assets"` 分页读取。需要生成报告时，直接把 JSON 路径交给 `report-agent.generate_report`，不要把完整 collect JSON 读进上下文。
- 不读取 `.env`，不输出完整 Secret。
- 不手动解析批量目标文件内容；批量文件直接交给 `--input-file` 或 MCP `run_batch_import`。
- MCP 下 collect agent 不生成报告；需要报告时调用 report agent。
