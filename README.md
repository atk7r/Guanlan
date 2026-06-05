# OSINT AI

`osint_ai` 是一个面向授权场景的资产采集、验证、学习与报告项目。

！当前处于beta阶段有问题可以留言告诉我！

核心链路：

```text
collect_server(MCP)
  -> workflow(dev/full)
  -> collectors(fofa/quake/zerozone/hunter)
  -> normalizers(per-platform -> 统一 Asset)
  -> merge(canonical_key 去重) + max_assets 按唯一资产截断
  -> verification(DNS / real_ip / alive_probe: httpx_probe 或 service_probe 分流)
  -> semantic_cleaner + reachability 重算
  -> report_writer(Markdown 报告 + asset_map.html 资产图)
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
- 策略模板与确定性兜底策略共用分层源策略：FOFA/Quake 作为基础测绘源；0.zone 配置 `ZEROZONE_KEY_ID` 后按组织关联/攻击面意图单独生成查询；奇安信鹰图 / Hunter 有 key 时作为国内补充源动态追加；模板不包含 DNS、real_ip、alive_probe 任务。
- collect workflow 必须先把四平台返回合规化为统一 Asset，再按 `canonical_key` 合并并按唯一资产截断 `max_assets`，最后才进入 DNS / real_ip / alive_probe 验证。
- 资产“已确认可达”只能来自本轮 `alive_probe`。
- 输出路径锚定项目根，不依赖当前工作目录。
- 不读 `.env`，不输出完整 secret，不保存 body 全文。
- 资产语义分类和可视化属于报告消费层；分类 JSON 由 skill 产出，代码只校验、兜底和渲染。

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
6. report-agent.generate_report(input_path=path, classification_path=可选)  # 需要报告时
7. report-agent.read_report(path=report_path)
```

不卡住规则：

- `check_env` 失败就停止，不继续采集。
- 没有 `strategy_path` 就跳过 `validate_strategy`。
- `run_collect` 成功后只使用返回的 collect JSON 路径。
- 不用 `view="full"` 读取大型 collect JSON；资产必须分页。
- report agent 只接收 collect JSON 路径和可选 `classification_path`，不接收完整 JSON 正文。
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
- 待验证：FOFA/Quake/zerozone/hunter 单源、WAF 拦截、或仅尝试过但未成功确认。
- 低质量：非 WAF 403/404、证书不匹配、明显错误页或噪声。

高价值入口只从“已确认可达”中筛选。

## 资产语义分类与可视化

报告中的“已确认可达 / 待验证 / 低质量”是确定性可达性分层；“统一身份认证、VPN、教务、OA、基础设施、第三方旁站”等是业务语义分类，两者互相独立。

可选流程：

```text
asset_classification skill
  -> report-agent.validate_asset_classification
  -> report-agent.save_asset_classification
  -> report-agent.generate_report(input_path, classification_path)
```

`generate_report` 会生成：

- `report.md`：Markdown 报告，包含可选“资产语义分类(AI)”和 Mermaid“资产架构图”。
- `asset_map.html`：纯 HTML/CSS/JS 的单文件网络资产测绘架构图，离线可打开，数据位于文件顶部 `const data`。
- `summary.json`：报告摘要。

`asset_map.html` 的底部“高价值资产（优先级：高）”清单按归属分组展示：

- `本校/本单位资产`
- `第三方/旁站·非本单位`

资产条目后面的括号只写业务种类标签，例如 `VPN`、`SSO`、`OA`、`邮件`、`真实IP`、`管理端口`；不要写 `本校资产`、`第三方旁站`、`非本校` 这类归属词。归属由分组表达，种类由 `desc` 或模板兜底识别表达。高价值清单内部按资产种类排序。

独立可复用 Skill：

```text
asset-mapping-viz/
├── SKILL.md
├── references/
├── assets/template.html
└── examples/data.example.json
```

`asset-mapping-viz` 用于把任意目标的一批域名/IP 归类、标状态、生成极简标签，并渲染为 HTML 资产架构图。换学校、企业、政府或医院目标时，只需要准备新的 data JSON，模板和规则不变。生成 data 时，`desc` 应写资产用途/种类，不写归属；如果标题或 URL 没有明显关键字，由 AI 根据分类、端口、标题和上下文判断一个中性种类标签。

## 验证

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

## Source policy

- Intent templates and deterministic fallback strategies use the same source policy.
- FOFA / Quake run as the primary parallel mapping sources.
- With `ZEROZONE_KEY_ID`, strategy generation adds separate 0.zone organization-association / attack-surface queries instead of translating FOFA/Quake queries mechanically.
- With a 奇安信鹰图 / Hunter key, strategy generation appends Hunter as a domestic mapping supplement.
- Full mode dispatches FOFA/Quake/0.zone first, then Hunter if configured.
- Full and dev mode normalize platform hits, merge by `canonical_key`, cap by unique assets, then run DNS / real_ip / alive_probe verification.
- Strategy files remain query-only: no `dns`, `real_ip`, or `alive_probe` tasks.
