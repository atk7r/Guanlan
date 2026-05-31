# OSINT AI 执行手册

本文是 Claude/Codex 接手本项目时的操作手册。当前状态只看 `HANDOFF.md`；长期规则看本文；用户说明优先级最高。

## 0. 必守约束

- Claude Code / Codex 全程必须使用中文：工具调用前说明、执行进度、MCP 输入输出解释、错误分析、最终总结都必须中文。除命令、路径、代码标识、JSON 字段、英文专有名词外，不使用英文叙述。
- 代码不直接调用 LLM。AI/skill 的 JSON 产物只能作为参数传入，代码只做校验、规范化和消费。
- strategy / 策略模板只允许 FOFA、Quake query。禁止把 `dns`、`real_ip`、`alive_probe` 写进策略。
- “已确认可达”只能由本轮 `alive_probe` 判定：状态码 `200/302/401` 且标题有意义。FOFA/Quake 单源只能是“待验证”。
- 输出路径必须锚定项目根：`PROJECT_ROOT`、`runtime.config.OUTPUT_DIR` 或模块内固定根路径。禁止依赖 CWD。
- `feature_store.py` 保持纯函数；配置、AI resolver 等外部依赖通过参数或回调注入。
- 不读 `.env`，不输出完整 secret，不存 body 全文。
- 测试使用标准库 `unittest`，不新增依赖。

## 1. 采集链路

```text
collect_server(MCP)
  -> workflow(dev/full)
  -> collectors(fofa/quake + 后置 dns/real_ip/alive_probe)
  -> semantic_cleaner(TLS/WAF/多源可信度评分)
  -> report_writer(可信度分层报告)
```

采集模式由 `apps/config/config.ini` 控制：

```ini
[collect_agent]
dev = true
```

- `dev = true`：运行 dev workflow。
- `dev = false`：运行 full workflow。
- CLI 和 MCP 都不传 `mode`。

CLI 采集后自动学习开关（默认关）：

```ini
[learning]
auto_learn = false
```

- `auto_learn = true`：CLI（`main.py`）采集结束后自动触发 learning/memory，单目标与批量、dev/full 都触发；学习失败只告警，不影响采集结果。
- 该开关只作用于 CLI 编排层。`run_collect_workflow` 与 MCP `run_collect` 始终保持纯采集，不读 memory、不写 lessons，不受此开关影响。

## 2. 不会卡住的 MCP 调用流程

执行 MCP 时必须按“调用 -> 成功条件 -> 下一步”推进。不要在一个步骤里等待另一个 agent 的结果，不要读取完整大 JSON。

### 2.1 单目标采集

第 1 步：环境检查

```text
server: collect-agent
tool: check_env
input: {"refresh": false}
```

成功条件：返回脱敏环境摘要。  
失败处理：停止采集，向用户报告缺失依赖、配置或凭证状态；不要继续 `run_collect`。

第 2 步：策略校验，只在用户提供 `strategy_path` 时执行

```text
server: collect-agent
tool: validate_strategy
input: {"strategy_path": "output/strategy_agent/generated/example.com.iterated.json"}
```

成功条件：策略有效，且只包含 FOFA/Quake query。  
跳过条件：用户未提供 `strategy_path` 时直接跳到第 3 步，让 collect workflow 按 `target_type` 读取 `strategies/<category>.json`。  
失败处理：停止采集，报告校验错误；不要手工修出 dns/real_ip/alive_probe 任务。

第 3 步：执行采集

```text
server: collect-agent
tool: run_collect
input: {"target": "example.com", "target_type": "education"}
```

或：

```text
server: collect-agent
tool: run_collect
input: {"target": "example.com", "strategy_path": "output/strategy_agent/generated/example.com.iterated.json"}
```

成功条件：返回 collect JSON 路径，通常在 `paths.dev_result`、`paths.full_result`、`paths.batch_result` 或同等 `paths` 字段中。  
失败处理：报告 collector / workflow 错误摘要。  
禁止事项：不要在这里生成报告；不要等待 learning；不要再传 `mode`。

第 4 步：读取采集结果摘要

```text
server: collect-agent
tool: read_collect_json
input: {"path": "<collect_json_path>"}
```

成功条件：返回 `summary`、`verification_summary`、`tls_summary` 等摘要。  
失败处理：确认路径是否来自第 3 步返回值；不要猜 CWD 相对路径。  
禁止事项：不要默认 `view="full"` 读取完整 collect JSON。

第 5 步：需要资产明细时分页读取

```text
server: collect-agent
tool: read_collect_json
input: {"path": "<collect_json_path>", "view": "assets", "offset": 0, "limit": 50}
```

成功条件：返回当前分页资产。  
继续条件：需要更多资产时增加 `offset`，每次保持小分页。  
禁止事项：不要把完整 assets 灌进上下文。

第 6 步：需要报告时才生成报告

```text
server: report-agent
tool: generate_report
input: {"input_path": "<collect_json_path>"}
```

成功条件：返回 report / summary 路径。  
失败处理：只报告 report-agent 错误；不要重新采集。

第 7 步：读取报告

```text
server: report-agent
tool: read_report
input: {"path": "<report_path>"}
```

成功条件：返回报告正文或摘要。  
注意：report 只接收 collect JSON 路径，不接收已展开的 JSON 对象。

### 2.2 批量采集

```text
collect-agent.check_env
  -> collect-agent.run_batch_import
  -> collect-agent.list_collect_results
  -> collect-agent.read_collect_json
```

`run_batch_import` 输入只传文件路径：

```json
{"input_file": "targets.txt"}
```

不要手动读取并解析批量目标文件内容；交给工具处理。

### 2.3 学习与记忆是采集后的独立动作

采集完成默认不会自动学习，也不会自动写 memory。只有用户要求学习、入库、迭代策略时才执行。

例外：当 `config.ini` 的 `[learning] auto_learn = true` 时，CLI（`main.py`）会在采集结束后于编排层自动调用下面的 learning workflow（单目标 + 批量，dev/full 均触发），学习失败只告警不影响采集。MCP `run_collect` 不受影响，仍需手动单独执行学习。

本地 CLI：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target example.edu --target-type education --collect <collect_json_path>
```

dry-run：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target example.edu --target-type education --collect <collect_json_path> --no-write
```

成功条件：返回 lessons、memory 更新摘要或 canonicalization 提案。  
失败处理：报告 learning 错误；不要重新运行 collect，除非用户明确要求。  
禁止事项：不要把 learning 放进 `run_collect` 的等待链路里。

### 2.4 防卡住检查表

- 每个 MCP 调用前说明：步骤编号、server、tool、输入、预期输出。
- 每个 MCP 返回后说明：是否成功、关键路径/摘要、下一步。
- 上述说明必须使用中文；不要用英文过程说明替代中文说明。
- `check_env` 失败就停止。
- 没有 `strategy_path` 就跳过 `validate_strategy`。
- `run_collect` 成功后只使用返回的路径，不猜路径。
- 大 JSON 只读 summary；资产用 `view="assets"` 分页。
- report 只拿 collect JSON 路径，不拿完整 JSON 正文。
- learning/memory 只在采集后单独执行，不阻塞采集和报告。
- 后台任务刚完成时，不要并发读取同一个大 JSON。

## 3. 策略与记忆

策略侧三个独立 agent：

- `strategy_agent`：生成 FOFA/Quake query。
- `strategy_learning_agent`：从本轮采集结果学习 query 与特征效果。
- `strategy_memory_agent`：按分类存取长期特征库。

采集 workflow 与学习/记忆隔离：

- `run_collect` 只采集，不自动读取 memory，不自动写入 lessons。
- 需要使用历史经验时，先由 strategy agent 读取 memory 并生成迭代策略，再把策略传给 collect。
- 需要入库本轮经验时，采集结束后单独运行 learning/memory workflow。

`strategies/` 是扁平结构，每个分类一个 JSON：

```text
strategies/generic.json
strategies/education.json
strategies/enterprise.json
strategies/government.json
strategies/healthcare.json
strategies/research.json
```

MCP/agent 生成的迭代策略写入：

```text
output/strategy_agent/generated/
```

## 4. CLI 流程

环境检查：

```powershell
.venv\Scripts\python.exe main.py --check-env
```

单目标采集：

```powershell
.venv\Scripts\python.exe main.py --target example.com
.venv\Scripts\python.exe main.py --target example.com --target-type education
```

使用已生成策略：

```powershell
.venv\Scripts\python.exe main.py --target example.com --strategy output/strategy_agent/generated/example.com.iterated.json
```

读取结果摘要：

```powershell
.venv\Scripts\python.exe scripts\show_collect.py <collect_json_path>
```

学习入库：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target <t> --target-type <ty> --collect <collect_json_path>
```

学习 dry-run：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target <t> --target-type <ty> --collect <collect_json_path> --no-write
```

## 5. 可达性与报告解释

可信度分层：

- 已确认可达：本轮 `alive_probe` 来源，状态码 `200/302/401`，标题有意义。
- 待验证：FOFA/Quake 单源、WAF 拦截、已尝试但未成功确认的资产。
- 低质量：非 WAF 的 403/404、证书 SAN 不匹配、明显错误页或噪声。

解释规则：

- `metadata.alive_probe_attempted = true` 只表示尝试过验证，不等于确认可达。
- `merged_sources` 或 `verified_by` 包含 `alive_probe`，且状态码/标题满足条件，才可说“已确认可达”。
- SSO/VPN/Admin/API/登录等关键词只有在已确认可达后才能进入高价值入口判断。
- WAF 403 不直接当噪声，通常留在待验证。
- `tls_error = san_mismatch` 不作为高价值入口依据。

## 6. 学习与语义去重

term 去重两层：

- 默认表层归一化：大小写、全半角、空白、技术字段版本尾巴等。
- 可选 AI 语义合并：AI/skill 输出 `alias_map`，代码按阈值消费；代码本身不调用 LLM。

历史回填工具默认 dry-run：

```powershell
.venv\Scripts\python.exe scripts\backfill_feature_store_canonical.py
.venv\Scripts\python.exe scripts\backfill_feature_store_canonical.py --category education --write
```

## 7. 验证命令

动手前后都跑：

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

## 8. Token 纪律

- 先看 `HANDOFF.md`，不要重扫全项目。
- 读采集结果优先用 `scripts/show_collect.py` 或 MCP 分页视图。
- 不把完整 assets 或完整 collect JSON 灌进上下文。
- 只读要改的文件；不要为了确认一个函数反复读整文件。
- 不在后台任务刚完成的瞬间并发读同一个大 JSON。
