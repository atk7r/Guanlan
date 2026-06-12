# OSINT AI 执行手册

本文是 Claude/Codex 接手本项目时的操作手册。当前状态只看 `HANDOFF.md`；长期规则看本文；用户说明优先级最高。

## 0. 必守约束

- Claude Code / Codex 全程必须使用中文：工具调用前说明、执行进度、MCP 输入输出解释、错误分析、最终总结都必须中文。除命令、路径、代码标识、JSON 字段、英文专有名词外，不使用英文叙述。
- 代码不直接调用 LLM。AI/skill 的 JSON 产物只能作为参数传入，代码只做校验、规范化和消费。
- strategy / 策略模板只允许 FOFA、Quake、zerozone、hunter query。禁止把 `dns`、`real_ip`、`alive_probe` 写进策略。
- “已确认可达”只能由本轮 `alive_probe` 判定：状态码 `200/302/401` 且标题有意义。FOFA/Quake/zerozone/hunter 单源只能是“待验证”。
- 输出路径必须锚定项目根：`PROJECT_ROOT`、`runtime.config.OUTPUT_DIR` 或模块内固定根路径。禁止依赖 CWD。
- `feature_store.py` 保持纯函数；配置、AI resolver 等外部依赖通过参数或回调注入。
- 不读 `.env`，不输出完整 secret，不存 body 全文。
- 测试使用标准库 `unittest`，不新增依赖。

## 1. 采集链路

```text
collect_server(MCP)
  -> workflow(dev/full)
  -> collectors(fofa/quake/zerozone/hunter)
  -> normalizers(per-platform -> 统一 Asset)
  -> merge(canonical_key 去重) + max_assets 按唯一资产截断
  -> verification(dnsx/socket DNS -> cdncheck 判 CDN -> real_ip -> alive_probe: httpx_probe 或 service_probe 分流)
  -> semantic_cleaner(TLS/WAF/多源可信度评分) + reachability 重算
  -> report_writer(可信度分层报告 + 可选 AI 资产语义分类 / Mermaid 架构图)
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

### 2.0 自主运营主循环（架构 B，单目标）

本节是自主运营的总入口，也是被启动 agent 的操作手册。给定一个 target，agent 按下面顺序自驱跑完，不需要用户逐步介入；每一步沿用 §2.4 防卡住规则与各节的成功/失败/兜底约定。

1. 环境：`collect-agent.check_env`（见 §2.1 第 1 步）。失败即停、报告，不继续。
2. 策略生成：按 §3.1 专家组两条流产出并保存 strategy（无历史记忆走流 1 从头生成；有记忆走流 2 在 base 上优化）。
   - 成功 -> 得到 `strategy_path`。
   - 失败 / `validate_strategy_object` 不过 -> 兜底（流 1 用 `build_strategy_from_template`，流 2 用 base），仍得到一份合法的 query-only strategy。
3. 采集：`collect-agent.run_collect(target, strategy_path)`（见 §2.1 第 3 步起）。
4. 摘要：`read_collect_json` 读 summary（§2.1 第 4–5 步），需要资产再分页。
5. ZeroZone 候选裁定（采集结果含 `zerozone_candidates` 时执行）：ZeroZone 是威胁情报源，关联宽松，其资产已被采集层与主资产池隔离，按 `zz_relation` 标注归属度（`supplementary`/`likely_target`/`org_match`/`cross_org_candidate`）。AI 读 collect JSON 的 `zerozone_candidates`，重点裁定 `cross_org_candidate`（疑似误报，未匹配任何核心资产）：结合 `zz_evidence`（中文依据）与 `zz_signals`（risk_score/leak/counterfeit）判断是否归入报告；`supplementary` 视为核心资产补充来源、`likely_target`/`org_match` 视为待确认关联资产。不得把 `cross_org_candidate` 直接当本单位暴露面结论。报告代码已确定性渲染「ZeroZone 关联情报候选」章节，AI 裁定结果作为补充说明。
6. 报告：**默认必跑 AI 资产分类链路**——先走 `asset_classification` skill -> `report-agent.validate_asset_classification` -> `report-agent.save_asset_classification`，再带 `classification_path` 调用 `report-agent.generate_report`（§2.1 第 6–7 步）。只有用户明确说“不要分类 / 快速出报告”时，才允许跳过分类直接 `generate_report`。分类缺失、校验反复不过或读取失败时报告必须兜底不中断（但不得用“没说要分类”当作跳过分类的理由）。
6.5. AI 自查回填（报告含 `needs_human` 资产时执行，人工只兜底）：`reachability_verdict=needs_human` 多来自「未探测 / 探测判不了」。先让 agent 把这些 host 交 `collect-agent.reverify_hosts(input_path, hosts)` 补一次**确定性探测**（DNS/real_ip/alive_probe，不调 LLM），写出 `*_reverified.json`；补探后 200/302/401 且标题有意义的，确定性可达性层自动升「已确认可达」，真正消解。再用 reverified collect JSON 重跑分类→报告（回到第 6 步），对仍判不了的资产保留 `needs_human` 落「待人工终裁」交人工。reverify 只补探测、不改任何可信度红线。
7. 学习（可选）：按 §2.3 单独运行 learning/memory，沉淀本轮经验供下一轮流 2 使用。

要点：**AI 专家组生成策略是默认路径**；只有专家组不可用或失败才退静态模板。纯采集（跳过第 2 步策略生成）只在用户明确要求或仅做快速验证时使用。

启动（headless 自主运营）：在项目根用 Claude Code headless 启动，自动加载本 CLAUDE.md 与根目录 `.mcp.json`（已注册 5 个 server）。

```powershell
claude -p "按 CLAUDE.md §2.0 自主运营主循环执行，target=pku.edu.cn，target_type=education" `
  --permission-mode acceptEdits `
  --allowedTools "mcp__collect-agent__*,mcp__strategy-agent__*,mcp__report-agent__*,mcp__strategy-learning-agent__*,mcp__strategy-memory-agent__*"
```

允许的工具限定为这 5 个 MCP server，禁止 shell / 破坏性操作；`ANTHROPIC` 凭证只在 Claude Code 运行时，不进 MCP 工具、不进对话、不写日志。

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

成功条件：策略有效，且只包含 FOFA/Quake/zerozone/hunter query。
无 `strategy_path` 时（默认自主路径）：先按 §2.0 第 2 步 / §3.1 跑专家组生成并保存 strategy，拿到 `strategy_path` 后再回到第 3 步；专家组不可用或失败，才退回让 collect workflow 按 `target_type` 读 `strategies/<category>.json`。仅快速验证或用户明确要纯采集时，可直接跳到第 3 步用模板。  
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

成功条件：返回 `summary`、`strategy_summary`、`verification_summary`、`wildcard_clusters` 等 full/dev 统一摘要。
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

第 6.0 步（默认执行）：AI 资产语义分类。生成报告默认就要先产出资产语义分类，让 `asset_map.html` / Mermaid 架构图带业务类目；只有用户明确要求“纯采集 / 不要分类 / 快速出报告”时才跳过本步。**不要因为用户只说“生成报告/HTML”就省掉分类直接 `generate_report`——那只会得到归属兜底分组，不是业务架构分类。**

```text
skill: agents/report_agent/skills/asset_classification
input: collect JSON 的资产摘要（asset/asset_type/title/tags/source/confidence/tls/status/reachability/cdn_bypass/resolved_domains/real_ips），不要输入 body 全文、secret、cookie、token、headers。AI 可对 pending/low 资产给正交 reachability_verdict（likely_real/likely_noise/needs_human），不改「已确认可达」。
```

成功后先自检：

```text
server: report-agent
tool: validate_asset_classification
input: {"classification": <asset_classification 输出 JSON>}
```

成功条件：返回 `{"valid": true, "errors": []}`。  
失败处理：按 `errors` 让 skill 重生成；反复不过则跳过保存，交给报告代码的确定性兜底分类，不中断报告。

自检通过后保存：

```text
server: report-agent
tool: save_asset_classification
input: {"target": "<target>", "classification": <asset_classification 输出 JSON>, "run_id": "<run_id 可选>"}
```

成功条件：返回 `path`，位于 `output/report_agent/<target>/classification.json`（覆盖写，不留历史）。

```text
server: report-agent
tool: generate_report
input: {"input_path": "<collect_json_path>", "classification_path": "<第 6.0 步保存的分类路径，默认必传；仅纯采集模式可省>"}
```

成功条件：返回 report / summary / asset_map 路径；`asset_map.html` 是单文件 HTML 资产测绘架构图，可直接离线打开。  
失败处理：只报告 report-agent 错误；不要重新采集。分类缺失、读取失败或校验不过时只告警并兜底，不得阻断报告生成。

第 7 步：读取报告

```text
server: report-agent
tool: read_report
input: {"path": "<report_path>"}
```

成功条件：返回报告正文或摘要；`read_report` 也可读取 `asset_map.html`。  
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
- report 只拿 collect JSON 路径；默认还要带第 6.0 步产出的 `classification_path`（仅纯采集模式可省）。不要把完整 collect JSON 正文传给 report。
- learning/memory 只在采集后单独执行，不阻塞采集和报告。
- 后台任务刚完成时，不要并发读取同一个大 JSON。

## 3. 策略与记忆

策略侧三个独立 agent：

- `strategy_agent`：生成 FOFA/Quake/zerozone/hunter query。
- `strategy_learning_agent`：从本轮采集结果学习 query 与特征效果。
- `strategy_memory_agent`：按分类存取长期特征库。

采集 workflow 与学习/记忆隔离：

- `run_collect` 只采集，不自动读取 memory，不自动写入 lessons。
- 需要使用历史经验时，先由 strategy agent 读取 memory 并生成迭代策略，再把策略传给 collect。
- 需要入库本轮经验时，采集结束后单独运行 learning/memory workflow。

### 3.1 策略生成专家组工作流（两条入口）

策略由 AI skill 专家组（生成 / 审核 / 补充）生成，由 agent 编排现有 skill 与 MCP 工具完成，不新增代码、不触采集代码、不涉及任何密钥。详见 `agents/strategy_agent/README.md`。

- 生成（意图）：`query_intelligence` skill 设计抽象 `query_intents`。
- 生成（query）：`query_generation` skill 把 intents 翻成各平台 query 字符串，**query 全部由 AI 生成**（代码 `query_builder` 降级为失败兜底；query 字符串由 `osint_ai/ai/ai_output_validation.py` 的确定性语法 linter 把关：引号/括号配对、平台字段名白名单、scope 绑定、size≤100，已硬接入 `validate_strategy_object` 与 collect 的 `validate_strategy`，AI 漏引号/越界的 query 入队前必被拦下并触发兜底）。
- 审核：`strategy_reviewer` skill。
- 补充：`query_intelligence` 的 Category Feature Analyst，折入 `retrieve_strategy_hints` 记忆特征与 base 策略特征。

流程（每个 AI 生成步骤后调对应确定性校验工具自检，返回 `valid=false` 就按 `errors` 修正重生成，反复不过才走兜底）：

- 流 1（无策略）：`target_intelligence` -> `validate_target_profile` -> `retrieve_strategy_hints` -> `query_intelligence`(base 为空) -> `validate_query_intents` -> `query_generation` -> `strategy_reviewer` -> `validate_strategy_object`(含确定性 query 语法 linter) -> `save_strategy_object` -> `run_collect`。
- 流 2（有记忆策略）：`target_intelligence` -> `validate_target_profile` -> `build_strategy_from_memory`(得 base) -> `query_intelligence`(mode=optimize, base=记忆策略) -> `validate_query_intents` -> `query_generation` -> `strategy_reviewer` -> `validate_strategy_object`(含确定性 query 语法 linter) -> `save_strategy_object` -> `run_collect`。

AI 输出确定性校验工具（统一返回 `{valid, errors}`，纯结构/语法/范围校验，不判断语义对错）：`validate_target_profile`、`validate_query_intents`（strategy-agent）、`validate_learning_profile`（learning-agent）、`validate_alias_map`（memory-agent）、`validate_asset_classification`（report-agent）；query 任务校验已硬接入 `validate_strategy_object`。

兜底（专家组失败 / 输出非法 / 校验不过时回退，只告警不中断）：

- 流 1 回退 `build_strategy_from_template`（最终保底 `generate_tasks`）。
- 流 2 回退 `base_strategy`（记忆策略）本身。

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
- 待验证：FOFA/Quake/zerozone/hunter 单源、WAF 拦截、已尝试但未成功确认的资产。
- 低质量：非 WAF 的 403/404、证书 SAN 不匹配、明显错误页或噪声。

解释规则：

- `metadata.alive_probe_attempted = true` 只表示尝试过验证，不等于确认可达。
- `merged_sources` 或 `verified_by` 包含 `alive_probe`，且状态码/标题满足条件，才可说“已确认可达”。
- 已取消「高/低价值」资产划分：报告与 asset_map 不再按重要性给资产打高价值标/排序，所有资产按业务类目 + 归属平铺呈现，价值由人工判断（信息全面性优先）。SSO/VPN/Admin/API/登录等仍可作为业务类目语义，但不构成价值高低分层。
- WAF 403 不直接当噪声，通常留在待验证。
- 泛解析收敛必须保守：探活前只剪“明显合成主机名”（hex/深嵌套/_/acme/localhost 等），不得按“解析到通配 IP”剪；顶点通配（如 `*.a.edu.cn`）只接受 dnsx 主动确认；探活后只塌缩“噪声且状态等于 catchall_status”的成员，状态偏离的命名子域（如 WAF 403/临时 502）继续保留待验证。
- `tls_error = san_mismatch` 归低质量，不作为已确认可达依据。

ZeroZone 关联情报候选：

- ZeroZone（零零信安）是威胁情报源，不是测绘引擎，关联规则宽松（公司名 / 证书 / 备案号），易带回非目标组织资产（如把别校邮箱、公网科普站关联到目标）。采集层已把 ZeroZone 资产从主资产池（FOFA/Quake/Hunter）分离，单独写入 collect JSON 的 `zerozone_candidates`，不污染「已确认可达 / 待验证 / 低质量」分层。
- 每条候选带 `zz_relation`（`supplementary`=已在核心资产中 / `likely_target`=同网段或子域 / `org_match`=组织名匹配 / `cross_org_candidate`=疑似误报）、`zz_evidence`（中文判定依据）、`zz_signals`（risk_score/leak/counterfeit/accuracy）。
- `cross_org_candidate` 是疑似跨组织误报，**必须经 AI/人工裁定后才能纳入暴露面结论**，不得直接当本单位资产。报告代码确定性渲染「ZeroZone 关联情报候选」章节并单列疑似误报清单；`summary.json` 的 `zerozone_candidates` 字段给各关联度计数。

组织 scope 查询关联候选：

- 不止 ZeroZone——FOFA `org=`/`icp=`、Quake `org:`/`icp:`、Hunter `as_org=` 等**纯组织 scope 查询**（含组织字段且无 domain/host/cert/ip 约束）同样靠组织名召回，易带回旁站。采集层用 `_is_org_scope_query` 识别这类任务并在**探活前分流**（`split_org_scope_for_probe`）。
- 分流规则（兼顾「每个真实资产都测试到」与「不让旁站污染主池」）：`supplementary`（已在核心）/`likely_target`（同网段·子域）/`org_match`（组织名匹配）→ **并入主采集正常探活、进主资产台账**；只有 `cross_org_candidate`（host/IP/网段/组织名全不匹配）→ 隔离写入 collect JSON 的 `org_scope_candidates`，不探活、不进主池。
- `domain="x" && org="y"` 这类有强 scope 约束的组合查询是安全的，仍留在主采集。候选字段为中性 `relation`/`evidence`/`source`（fofa/quake/hunter）。
- `cross_org_candidate` 需 AI/人工裁定。报告渲染「组织 scope 查询关联候选」章节并单列疑似旁站清单；`summary.json` 的 `org_scope_candidates` 给计数。AI 在评估阶段须一并裁定 `zerozone_candidates` 与 `org_scope_candidates`（ZeroZone 是威胁情报源，全部隔离待裁定，不并入探活；区别于 org-scope 的测绘源处理）。

AI 资产语义分类：

- “已确认可达 / 待验证 / 低质量”是确定性可达性分层；“认证入口 / 教务 / 图书馆 / OA / VPN / 院系站群 / 第三方旁站 / 噪音”等是 AI 业务语义分类，两者正交。
- 代码不直接调用 LLM；资产语义分类只能来自 `asset_classification` skill 输出 JSON，代码只做 `validate_asset_classification` 校验、规范化、渲染和兜底。
- `asset_classification` 输入只能是资产摘要：`asset`、`asset_type`、`title`、`tags`、`source`、`confidence`、`tls`、`status`、`reachability`、`cdn_bypass`、`resolved_domains`、`real_ips`；禁止喂 body 全文、secret、cookie、token、headers。`reachability`（confirmed/pending/low）只读;`cdn_bypass` 是确定性 CDN/WAF 源站绕过结局（`result`=matched/no_match/no_candidates）。
- 分类 JSON 保存到 `output/report_agent/<target>/classification.json` 后，通过 `generate_report(..., classification_path=...)` 消费。同一目标的报告产物（`report.md`、`asset_map.html`、`summary.json`、`classification.json`、`recon.json`）统一收敛在 `output/report_agent/<target>/`，每次覆盖、不分 `reports/`、`latest/`、`run_id` 子层。
- `recon.json` 是 **AI 可读测绘结果（攻击面清单）**，`generate_report` 确定性同步生成（`osint_ai/ai/recon.py`，不调 LLM），供**已授权**的 AI 渗透 agent 读取规划：含 `infrastructure`（IP→站点架构）、`assets`（每资产带 `reachability`/`verdict`/`needs_human`/`category`/`entry_type`/`protection`/`evidence`）、`entry_points`（SSO/VPN/admin/api/storage_console/monitoring 等高关注入口）、`needs_human`、`verification_tasks`。**只陈述侦察事实与核查建议，不含 exploit/payload/绕过步骤**；下游 agent 在授权内自行测试。结构由 `validate_recon`（report-agent MCP）确定性校验。
- 分类缺失时保持旧报告形态；分类 JSON 无效、读取失败或反复校验不过时，报告用确定性弱分类兜底并继续生成。
- 待验证资产表在有分类 JSON 或兜底分类时，应显示 AI/兜底语义原因；该原因来自 `assets[].reason`、类目、归属和置信度。
- 探测判不了的资产（pending/low）可由 AI 给**正交可达性研判** `assets[].reachability_verdict` ∈ `likely_real`/`likely_noise`/`needs_human`，与确定性可达性分层正交、**不得改写「已确认可达」**（只对 pending/low 设，confirmed 永不设）。报告「待验证/低质量」表的「原因」列优先显示该研判 + 理由（缺失退确定性 `_reachability_analysis`），`needs_human` 资产单列「待人工终裁」章节交人工拍板。
- `needs_human` 不直接甩给人工：先由 `collect-agent.reverify_hosts(input_path, hosts)` 对这些 host（含未探测的 DNS-only 资产）补一次确定性探测并把可达性回填到 `*_reverified.json`（见 §2.0 第 6.5 步），补探能升 `confirmed`/降 `low` 的就此消解；重跑分类→报告后仍判不了的才留给人工。reverify 复用 `verify_assets_async`+归一+可达性回填，纯探测不调 LLM、不改可达性红线。
- verdict/业务类目按 `_asset_hostport` 归一匹配资产，url 形态（`https://x`）与裸 host（`x`）命中同一分类条目，避免探测过的资产漏匹配。
- CDN/WAF 绕过结局 `metadata.cdn_bypass`（确定性）随可达性回填存活：`result`=`matched`（找到疑似源站）/`no_match`（试了候选都不是源站）/`no_candidates`（无历史候选可试，绕过未真正发起）。绕过失败（后两种）作为「探测判不了」证据喂 AI 研判，并在报告原因列确定性呈现；历史 DNS 源未接时恒为 `no_candidates`。
- Markdown 报告内的架构图使用 Mermaid 纯文本代码块；组织节点在顶部，业务分类以 subgraph 分组，资产节点位于分类下方，第三方/旁站单独分组，并叠加可达性图标：✅已确认可达 / 🟡待验证 / ⛔低质量。
- `generate_report` 同步生成 `asset_map.html` 单文件 HTML 资产测绘架构图：数据位于文件顶部 `const data`，渲染逻辑动态生成 DOM，不依赖外部框架、图片或联网；不再渲染「高价值清单」，资产按业务类目卡片 + 第三方/旁站区块平铺，叠加可达性状态图标。
- 项目根 `asset-mapping-viz/` 是通用“网络资产测绘结果可视化” Skill：references 负责分类/状态/desc 规则，`assets/template.html` 负责离线 HTML 渲染，`examples/data.example.json` 作为数据规范样例。换目标时只生成新的 data JSON，不改模板逻辑。

## 6. 学习与语义去重

term 去重两层：

- 默认表层归一化：大小写、全半角、空白、技术字段版本尾巴等。
- 可选 AI 语义合并：AI/skill 输出 `alias_map`，代码按阈值消费；代码本身不调用 LLM。入库前先调 `validate_alias_map` 自检（结构、`confidence∈[0,1]`、`canonical` 可为 null），`valid=false` 不要传入 `remember_lessons`。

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
