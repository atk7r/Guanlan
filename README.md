# Guanlan

**Guanlan** 是一个面向授权场景的资产采集与报告工具。你给它目标域名，它会从测绘平台采集资产、做基础验证，并生成 Markdown 报告和 HTML 资产图。

**当前项目仍处于 beta 阶段，遇到问题可以反馈。**

## 概览

**输入目标**

![输入目标](./img/cc3.png)

**等待结果**

![等待结果](./img/cc.png)

![资产报告](./img/cc2.png)

## 设计思路与亮点

### 定位

Guanlan 面向**已授权**的资产盘点与暴露面梳理：给定一个目标域名/机构，自动从多个测绘平台采集资产、做确定性验证、甄别真实归属，并产出可信度分层的报告与离线资产测绘图。它只陈述侦察事实与核查建议，不生成 exploit / payload / 绕过步骤。

### 核心理念：AI 自主运营 + 代码只做确定性消费

整个系统按「AI Agent 即引擎」设计——由 AI Agent 编排现有 Skill 与 MCP 工具自主跑完「策略生成 → 采集 → 验证 → 分类 → 报告」，而**代码本身从不直接调用 LLM**。AI 的产出只能以 JSON 形式作为参数传入，代码只负责校验、规范化、消费与确定性兜底。这条边界带来两个好处：

- **可复现、可审计**：所有落地决策（可达性分层、去重、归属判定、报告渲染）都是确定性纯函数，相同输入必得相同输出；AI 只提供语义增强。
- **故障自降级**：每个 AI 步骤后都接一个确定性校验器（`validate_target_profile` / `validate_query_intents` / `validate_strategy_object` / `validate_asset_classification` / `validate_alias_map` 等），校验不过即回退到确定性模板/兜底分类，链路永不中断。

### 三类 Agent + 五个 MCP Server

职责按 Agent 隔离，通过 5 个 MCP server 对外暴露，互不耦合：

| Agent | MCP Server | 职责 |
|---|---|---|
| `collect_agent` | `collect-server` | 纯采集与验证，不读记忆、不写经验 |
| `strategy_agent` | `strategy-server` | AI 专家组生成 FOFA/Quake/0.zone/Hunter query |
| `report_agent` | `report-server` | 消费 collect JSON，渲染分层报告 / 资产图 / recon |
| `strategy_learning_agent` | `learning-server` | 从采集结果学习 query 与特征效果 |
| `strategy_memory_agent` | `memory-server` | 按分类存取长期特征库 |

**采集与学习/记忆严格隔离**：`run_collect` 始终是纯采集，不自动读 memory、不自动写 lessons；需要历史经验时先由策略 Agent 读记忆生成迭代策略再传入采集，需要沉淀经验时采集后单独触发学习。这样保证每轮采集结果干净、可独立复现。

### 采集与验证链路

```text
collect_server(MCP)
  → workflow(dev/full)
  → collectors(fofa/quake/zerozone/hunter)        多源并行采集
  → normalizers(每平台 → 统一 Asset 模型)
  → merge(canonical_key 去重) + max_assets 截断
  → verification:  dnsx/socket DNS → cdncheck 判 CDN → real_ip 回溯源站
                   → alive_probe(httpx_probe / service_probe 分流)
  → semantic_cleaner(TLS/WAF/多源可信度评分) + reachability 重算
  → report_writer(可信度分层 + AI 资产语义分类 + Mermaid/HTML 架构图 + recon 攻击面清单)
```

### 设计亮点

- **确定性可达性分层，与 AI 业务语义分类正交。** 「已确认可达 / 待验证 / 低质量」是由本轮 `alive_probe`（状态码 200/302/401 且标题有意义）确定性判定的可达性层；测绘平台单源只能是「待验证」。「认证入口 / 教务 / VPN / 邮件 / 院系站群 / 第三方旁站」等是 AI 给的业务语义分类。两者正交叠加——AI 永远不能把单源资产改写成「已确认可达」，可达性红线由代码守住。

- **真实归属甄别，对抗测绘噪声。** 测绘平台关联宽松，易带回旁站、泛解析噪声、VPN 隧道。系统用一组确定性收敛器分而治之：ZeroZone 威胁情报源整体隔离进 `zerozone_candidates`、纯组织 scope 查询的旁站隔离进 `org_scope_candidates`（均按归属度标注、交 AI/人工裁定）；泛解析子域保守收敛（`wildcard`）；WebVPN/零信任隧道折叠为「网关 + N 条隧道」（`vpn_fold`）；并按证书 SAN / favicon / C 段聚成「同源关联簇」揭示真实基础设施分布（`cluster`）。

- **策略只允许 query-only，安全边界硬编码。** 策略模板只能含 FOFA/Quake/0.zone/Hunter query；`dns`/`real_ip`/`alive_probe` 禁止进策略（这些由采集层在平台返回资产后自动执行）。query 全部由 AI 专家组生成，再经确定性语法 linter（引号/括号配对、平台字段白名单、scope 绑定、size≤100）把关，漏引号/越界的 query 入队前必被拦下并触发模板兜底。

- **防卡死的 MCP 编排协议。** 每个 MCP 调用按「调用 → 成功条件 → 下一步」推进，不在一步里等待另一个 Agent；大 JSON 只读 `summary`，资产用分页 `assets` 视图，避免把整份采集结果灌进上下文。

- **三种报告产物，一份给人两份给机器。** `report.md` 是可信度分层报告（含文本架构树）；`asset_map.html` 是不依赖联网/框架的单文件离线资产测绘图（按承载 IP 展示站点分布与保护状态）；`recon.json` 是 AI 可读的攻击面清单（基础设施、入口点、待核查任务），供**已授权**的下游 Agent 规划——只含侦察事实，不含 exploit。

- **展示层去重/降噪 + 代码版本戳。** 报告渲染时按 `host[:port]` 折叠同一入口的纯写法差异（`http://`/`https://`/裸域名），并把同主机的情报源端口扫描噪音折叠为一条汇总行；计数与表格同源，天然一致。每份报告盖一个源码短哈希「代码版本」戳，常驻 MCP 进程是否加载了最新代码一目了然。

- **不碰敏感数据。** 不读 `.env`，不输出完整 secret，不存 body 全文；输出路径锚定项目根，不依赖 CWD；测试只用标准库 `unittest`，零额外依赖。

### 目录速览

```text
agents/            五个 Agent（collect / strategy / report / learning / memory）
osint_ai/
  collectors/      各平台采集器 + 验证器(dns/cdncheck/real_ip/alive_probe/...)
  normalizers/     各平台归一 + merge/cluster/wildcard/vpn_fold/bridge
  ai/              report_writer / semantic_cleaner / recon / 校验器（均不调 LLM）
  schemas.py       统一 Asset / Task 模型与策略安全字段
osint_mcp/         五个 MCP server 封装
strategies/        各目标分类的 query-only 策略模板
asset-mapping-viz/ 通用「资产测绘可视化」Skill（离线 HTML 模板）
```

## 1. 准备环境

在项目根目录创建虚拟环境并安装依赖：

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

检查运行环境：

```powershell
.venv\Scripts\python.exe main.py --check-env
```

建议安装这些外部工具，缺失时部分能力会降级：

- `dnsx`：批量 DNS 解析。
- `cdncheck`：CDN / WAF / 云边缘识别。
- ProjectDiscovery `httpx`：HTTP 探活。

## 2. 配置凭证

按需在系统环境变量里配置测绘平台凭证：

```text
FOFA_EMAIL
FOFA_KEY
QUAKE_TOKEN
ZEROZONE_KEY_ID
QIANXIN_HUNTER_API_KEY
```

Hunter 也兼容：

```text
QAX_HUNTER_API_KEY
QIANXIN_HUNTER_KEY
```

项目不会读取 `.env`。如果用 `setx` 新增环境变量，记得重启终端或 MCP 进程。

## 3. 选择采集模式

编辑 `apps/config/config.ini`：

```ini
[collect_agent]
dev = true
```

- `dev = true`：开发/调试输出。
- `dev = false`：full 输出。

CLI 和 MCP 都不用传 `mode`，只改这个配置即可。

## 4. 运行采集

单目标采集：

```powershell
.venv\Scripts\python.exe main.py --target example.com
```

指定目标类型：

```powershell
.venv\Scripts\python.exe main.py --target example.com --target-type education
```

使用已生成策略：

```powershell
.venv\Scripts\python.exe main.py --target example.com --strategy output/strategy_agent/generated/example.com.iterated.json
```

采集结果通常会写入：

```text
output/collect_agent/dev_results/
output/collect_agent/full_results/
```

## 5. 查看采集摘要

```powershell
.venv\Scripts\python.exe scripts\show_collect.py output/collect_agent/full_results/example.com_*.json
```

如果你通过 MCP 使用，推荐顺序是：

```text
1. collect-agent.check_env
2. collect-agent.run_collect
3. collect-agent.read_collect_json
4. report-agent.generate_report
5. report-agent.read_report
```

资产很多时，不要读取完整 JSON；用分页读取 assets 视图。

## 6. 生成报告

CLI 采集后可用 report agent 生成报告。报告会包含：

- `report.md`：Markdown 报告。
- `asset_map.html`：可离线打开的资产图。
- `summary.json`：摘要 JSON。

报告常见输出目录：

```text
output/report_agent/
```

报告分层含义（确定性可达性层，与 AI 业务语义分类正交）：

- 已确认可达：本轮探活确认的资产（状态码 200/302/401 且标题有意义）。
- 待验证：测绘平台单源发现、WAF 拦截、或尚未成功确认的资产。
- 低质量：明显错误页、噪声、证书不匹配等。

报告已取消「高/低价值」资产划分：所有资产按业务类目 + 归属平铺呈现，价值由人工判断（信息全面性优先）。SSO/VPN/Admin/API 等仍作为业务语义类目，但不构成价值高低分层。

## 7. 运行学习（可选）

手动学习：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target example.edu --target-type education --collect output/collect_agent/full_results/example.json
```

只看学习提案、不写入：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target example.edu --target-type education --collect output/collect_agent/full_results/example.json --no-write
```

如果希望 CLI 采集结束后自动学习，编辑 `apps/config/config.ini`：

```ini
[learning]
auto_learn = true
```

## 8. 常用验证命令

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

## 9. 更多说明

- AI / Agent 接手说明：`README_ROBOT.md`
- Claude / Codex 执行手册：`CLAUDE.md`
- 当前分支交接快照：`HANDOFF.md`
- 平台字段参考：`docs/API.md`
- 外部工具帮助：`docs/help.md`
