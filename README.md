# OSINT AI

`osint_ai` 是一个面向授权场景的资产采集、验证、学习与报告项目。

核心链路：

```text
collect_server(MCP)
  -> workflow(dev/full)
  -> collectors(fofa/quake/zerozone/hunter + 后置 dns/real_ip/alive_probe)
  -> semantic_cleaner
  -> report_writer
```

策略侧独立链路：

```text
strategy_agent     AI 专家组生成策略与 query（见下）
strategy_learning_agent 从采集结果学习特征
strategy_memory_agent   按分类保存与读取特征库
```

策略由 AI skill 专家组生成（架构 B：agent 自主驱动，详见 `agents/strategy_agent/README.md`）：

```text
target_intelligence(画像) -> retrieve_hints(记忆)
  -> query_intelligence(策略/query_intents)
  -> query_generation(AI 按平台生成 query 字符串)
  -> strategy_reviewer(审核) -> validate(兜底) -> save -> run_collect
```

- 流 1（无策略）从头生成；流 2（有记忆策略）在 base 上优化。
- query 全部由 `query_generation` skill 生成；代码 `query_builder` 降为确定性兜底 + 静态模板展开器。

## 关键原则

- 代码不直接调用 LLM；AI/skill 结果作为 JSON 参数传入。
- 策略模板与确定性兜底策略共用默认源策略：基础源为 FOFA/Quake；配置 `ZEROZONE_KEY_ID` 后追加 zerozone；配置奇安信鹰图 / Hunter key 后追加 hunter；模板不包含 DNS、real_ip、alive_probe 任务。
- 资产“已确认可达”只能来自本轮 `alive_probe`。
- 输出路径锚定项目根，不依赖当前工作目录。
- 不读 `.env`，不输出完整 secret，不保存 body 全文。

## 采集模式

采集模式只由 `apps/config/config.ini` 控制：

```ini
[collect_agent]
dev = true
```

- `true`：dev workflow。
- `false`：full workflow。
- CLI/MCP 不传 `mode`。

CLI 采集后自动学习开关（默认关）：

```ini
[learning]
auto_learn = false
```

- `true`：CLI（`main.py`）采集结束后自动触发 learning/memory，单目标 + 批量、dev/full 均触发，学习失败只告警不影响采集。
- 仅作用于 CLI 编排层；`run_collect_workflow` 与 MCP `run_collect` 始终保持纯采集，不受影响。

## CLI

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

零零信安 0.zone API：

- 凭证环境变量：`ZEROZONE_KEY_ID`
- 查询接口：`POST https://0.zone/api/data/`
- 默认资产查询类型：`query_type = "site"`，单页最多 `pagesize = 100`
- 策略任务示例：

```json
{
  "collector": "zerozone",
  "query": "example.com",
  "query_type": "site",
  "size": 100,
  "priority": "high"
}
```

奇安信鹰图 / Hunter API：

- 凭证环境变量：优先使用 `QIANXIN_HUNTER_API_KEY`，兼容 `QAX_HUNTER_API_KEY` / `QIANXIN_HUNTER_KEY`
- 查询接口：`GET https://hunter.qianxin.com/openApi/search`
- Hunter 查询会由 collector 把语句做 URL 安全 Base64 编码写入 `search` 参数，并自动补 `page` / `page_size` / `is_web` / `start_time` / `end_time`
- 默认展开策略：当前运行环境没有奇安信鹰图 / Hunter key 时不生成 hunter 任务；有 key 时默认追加 hunter
- Hunter 专用代理配置在 `apps/config/config.ini` 的 `[proxy.hunter]`。`enabled = true` 时，只有 Hunter 通过 `osint_ai.proxy` 读取 SOCKS5 代理；其他 collector 不受影响。

```ini
[proxy.hunter]
enabled = false
scheme = socks5
host = 127.0.0.1
port = 1080
username =
password =
```

```json
{
  "collector": "hunter",
  "query": "domain=\"example.com\"",
  "size": 100,
  "priority": "high"
}
```

读取采集摘要：

```powershell
.venv\Scripts\python.exe scripts\show_collect.py <collect_json_path>
```

## MCP

单目标采集按固定步骤执行：

```text
1. collect-agent.check_env(refresh=false)
2. collect-agent.validate_strategy(strategy_path)  # 仅用户提供 strategy_path 时
3. collect-agent.run_collect(target, target_type 或 strategy_path)
4. collect-agent.read_collect_json(path)           # 默认 summary
5. collect-agent.read_collect_json(path, view="assets", offset=0, limit=50)  # 需要资产时
6. report-agent.generate_report(input_path=path)   # 需要报告时
7. report-agent.read_report(path=report_path)
```

不卡住规则：

- `check_env` 失败就停止，不继续采集。
- 没有 `strategy_path` 就跳过 `validate_strategy`。
- `run_collect` 成功后只使用返回的 collect JSON 路径。
- 不用 `view="full"` 读取大型 collect JSON；资产必须分页。
- report agent 只接收 collect JSON 路径，不接收完整 JSON 正文。
- learning/memory 是采集后的独立动作，不在 `run_collect` 内等待。

示例：

```json
{"target": "example.com", "target_type": "education"}
```

```json
{"target": "example.com", "strategy_path": "output/strategy_agent/generated/example.com.iterated.json"}
```

## 学习与记忆

默认情况下采集不会自动读 memory，也不会自动写 lessons。需要学习时单独运行：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target example.edu --target-type education --collect output/collect_agent/dev_results/example.json
```

只看提案、不写入：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target example.edu --target-type education --collect output/collect_agent/dev_results/example.json --no-write
```

若希望 CLI 采集后自动跑上述 learning，把 `config.ini` 的 `[learning] auto_learn` 设为 `true` 即可（仅 CLI 生效，MCP 不变）。

历史特征库表层归一化回填：

```powershell
.venv\Scripts\python.exe scripts\backfill_feature_store_canonical.py
.venv\Scripts\python.exe scripts\backfill_feature_store_canonical.py --category education --write
```

## 报告分层

- 已确认可达：本轮 `alive_probe` 返回 `200/302/401` 且标题有意义。
- 待验证：FOFA/Quake 单源、WAF 拦截、或仅尝试过但未成功确认。
- 低质量：非 WAF 403/404、证书不匹配、明显错误页或噪声。

高价值入口只从“已确认可达”中筛选。

## 验证

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

## ZeroZone default source policy

- Intent templates and deterministic fallback strategies use the same default collector policy.
- Without `ZEROZONE_KEY_ID` and a 奇安信鹰图 / Hunter key, default query expansion is `fofa + quake`.
- With `ZEROZONE_KEY_ID`, default query expansion appends `zerozone`.
- With a 奇安信鹰图 / Hunter key, default query expansion appends `hunter`.
- Strategy files remain query-only: no `dns`, `real_ip`, or `alive_probe` tasks.
