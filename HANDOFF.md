# HANDOFF - 当前交接快照

> 单一事实源。接手时先读这一份，不要重扫全项目。完成工作后只更新“状态 / 未提交改动 / 刚完成 / 待办”，保持一屏。

## 状态

- 日期：2026-06-01
- 分支：`feat/strategy-flatten-and-term-dedup`（已推送 origin，PR #1 -> main 已开）
- 关键提交：`2f1b0e7` CLI auto_learn 开关 + 文档整合；更早 `8598578/6374e68/b1fe132/d1eefce` 扁平化/term 去重/query_builder/核心测试
- 当前基线：本轮新增 `query_generation` skill 等后 `120 passed`，`compileall` 通过
- 文档状态：`CLAUDE.md`、`README.md`、`agents/strategy_agent/README.md` 均 UTF-8 中文且已同步专家组两条流

## 架构方向（重要，已与用户确认）

- 项目目标 = **由 AI agent 自主运营的信息收集系统（架构 B）**：运行时的 LLM 就是 agent 本身（Claude Code / Agent SDK），按 skills 当 playbook 自主驱动现有 MCP 工具，**不是**代码内置 llm_client 调 API，**也不是**让 Claude 在对话里逐步辅助。
- 铁律「代码不直接调用 LLM」在架构 B 下成立：代码保持确定性，LLM 在代码之外，key 留代码、agent 看不到。
- 详见用户记忆 `project-vision-ai-driven`。

## 未提交改动（本轮，待提交）

- 策略生成专家组重构（纯文档/skill，不改代码）：
  - 新增 skill `agents/strategy_agent/skills/query_generation/`（SKILL.md + prompt.md）：query 全部由 AI 按 FOFA/Quake/0.zone 语法生成，唯一 query 生产者。
  - `query_intelligence` 收紧为**只出 query_intents（策略）**，不再出 query_tasks/最终 query；`platform_mapping` 降为非约束提示；新增 `base_strategy` 入参 + `optimize` 模式（流2）。
  - 两条流写进 `agents/strategy_agent/README.md` 与 `CLAUDE.md §3.1`：流1 无策略从头生成、流2 有记忆策略优化；含 `validate` 兜底。
- `query_builder` 定位变更（文档已述）：从主力降为“确定性兜底 + 静态模板展开器”；规划中的“语法 linter 白名单”尚未实现。
- 架构 B（headless 路线）落进 `CLAUDE.md`：新增 §2.0 自主运营主循环 + headless `claude -p` 启动命令；§2.1 第 2 步改为“无 strategy_path 默认先跑专家组，失败才退模板”。运营 playbook 即 CLAUDE.md，无独立文档。

- zerozone（0.zone 零零信安）采集适配补全（确定性代码，不碰 LLM）：
  - `worker_pool.py`：import `is_zerozone_configured`；`_skip_reason` 补 zerozone 未配 key / httpx 缺失跳过；`_error_message`/`_error_suggestion` 补 zerozone 文案。
  - `config.py`：`rate_limits` / `concurrency_limits` 补 `zerozone`（1.0 / 2），修掉之前 zerozone 落入「无界并发」的隐患。
  - `env_guard.py`：环境摘要打印补 `zerozone_configured`。
  - 默认展开源改为**按环境动态**：新增 `query_builder.default_intent_collectors()`，配置了 `ZEROZONE_KEY_ID` 时默认 `[fofa, quake, zerozone]`，未配则 `[fofa, quake]`。`expand_intent(collectors=None)` 走该动态默认；显式传 `collectors` 仍是纯函数不读环境。`worker_pool._skip_reason` 作为二次保险，在未配 key 时优雅跳过混入的 zerozone 任务。`test_query_builder.py` / `test_strategy_library.py` 受默认源影响的用例已用 `@patch.dict` 固定 `ZEROZONE_KEY_ID`（空串=双源 / 有值=三源），并各补一条「配 key→含 zerozone」动态用例。
  - 已接入但本轮无需改：dispatcher 同/异步分支、`_build_zerozone` 方言、`schemas` 的 collector enum / source_confidence(0.66) / query 校验、MCP `tools.py` check_env、`asset_verification.query_tasks_only`。
  - 已补齐策略侧遗漏：`strategy_generator.generate_tasks()` 走 `query_builder.expand_intent()` 动态默认源；`strategy_agent/schemas.HINT_COLLECTORS` 已包含 `zerozone`。

## 刚完成

- 策略生成链路重构为「target_intelligence -> retrieve_hints -> query_intelligence(策略/intents) -> query_generation(AI 生成 query) -> strategy_reviewer(审核) -> validate(兜底) -> save -> run_collect」。
- 明确两阶段不重叠：query_intelligence 出“查什么”，query_generation 出“query 字符串”。
- `query_generation` 已被 `list_available_skills` 自动发现。

## 待办 / 可选

- [ ] 提交本轮未提交改动（query_generation + query_intelligence 收紧 + 两条流 + CLAUDE.md §2.0 运营主循环）到 PR #1
- [ ] 架构 B 实跑验证：用 §2.0 的 headless `claude -p` 命令对一个真实 target 跑通（需配 `ANTHROPIC` 凭证 + FOFA/Quake 等 collector key）
- [ ] 可选：升级到 Claude Agent SDK 做产品形态启动器
- [ ] 可选：用 query_builder 字段表做一道 AI query 语法 linter（确定性、不碰 LLM）
- [ ] education 分类可灰度开启 `semantic_dedup=true` 实跑

## 常用命令

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
.venv\Scripts\python.exe scripts\show_collect.py <collect.json>
.venv\Scripts\python.exe scripts\run_learning.py --target <t> --target-type <ty> --collect <collect.json> --no-write
```

## 核心约束

- 代码不直接调用 LLM（架构 B：LLM = agent，在代码之外）；AI 产物只作为 JSON 参数传入，代码只校验/规范化/消费
- 策略只含 FOFA/Quake/zerozone query，禁止 dns/real_ip/alive_probe 任务；query 由 `query_generation` skill 生成，代码做校验与兜底
- “已确认可达”只由本轮 alive_probe(`200/302/401` + 有意义标题) 判定；单源只能待验证
- 输出路径锚定 `PROJECT_ROOT` / `OUTPUT_DIR`；`strategies/` 扁平，每类一个 JSON
- `feature_store.py` 保持纯函数；外部依赖通过参数/回调注入
- 不读 `.env`，不输出 secret，不存 body 全文；测试用 unittest，不加依赖

## 2026-06-01 ZeroZone strategy alignment update

- `strategy_generator.generate_tasks()` now uses `query_builder.expand_intent()` instead of hard-coded FOFA/Quake tasks.
- Deterministic fallback strategies now follow the same default source policy as intent templates: no `ZEROZONE_KEY_ID` -> `fofa + quake`; configured `ZEROZONE_KEY_ID` -> `fofa + quake + zerozone`.
- `agents.strategy_agent.schemas.HINT_COLLECTORS` now includes `zerozone`, so the previous strategy-side zerozone hint gap is closed.
- Tests added in `tests/test_strategy_generator.py`.
