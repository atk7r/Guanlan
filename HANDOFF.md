# HANDOFF - 当前交接快照

> 单一事实源。接手时先读这一份，不要重扫全项目。完成工作后只更新“状态 / 未提交改动 / 刚完成 / 待办”，保持一屏。

## 状态

- 日期：2026-05-31
- 分支：`feat/strategy-flatten-and-term-dedup`
- 已有提交：`8598578` 扁平化；`6374e68` term 去重；`b1fe132` query_builder/AI 残并/回填工具；`d1eefce` 核心测试/e2e/HANDOFF
- 当前基线：本轮新增 CLI 自动学习开关后 `113 passed`，`compileall` 通过
- 文档状态：`CLAUDE.md` 与 `README.md` 已重写为 UTF-8 中文；`CLAUDE_MCP.md`、`DEVELOPMENT.md` 已删除，避免重复漂移

## 未提交改动

- 本轮功能：新增 `[learning] auto_learn` 开关，CLI 采集后可选自动触发 learning/memory（默认关）
  - `apps/config/config.ini` 新增 `[learning] auto_learn = false`
  - `agents/collect_agent/config_loader.py` 新增 `is_auto_learn_enabled()`
  - `apps/cli/main.py` 新增 `_auto_learn()`，单目标 + 批量采集后按开关触发，失败只告警
  - `agents/collect_agent/input/batch_loader.py` 批量 run 记录补 `target_type`
  - `tests/test_cli_auto_learn.py` 新增 8 个用例
- 本轮文档：`CLAUDE.md`、`README.md` 补 `auto_learn` 开关说明；`HANDOFF.md` 更新状态
- 既有未提交：`scripts/show_collect.py`、`agents/strategy_learning_agent/workflow.py`、`scripts/run_learning.py`、`tests/test_learning_workflow.py`
- 已删除冗余文档：`CLAUDE_MCP.md`、`DEVELOPMENT.md`
- 注意：按用户要求暂不 `git commit` / `git push`

## 刚完成

- 新增 CLI 采集后自动学习能力：`config.ini [learning] auto_learn=true` 时，`main.py` 采集结束后在编排层自动调用 `run_learning_workflow`
- 范围：仅 CLI（单目标 + 批量），dev/full 都触发；`run_collect_workflow` 与 MCP `run_collect` 保持纯采集，未违反 2.3 节硬约束
- 失败处理：学习异常只往 stderr 告警，采集仍返回成功
- 同步文档：`CLAUDE.md` 采集模式段 + 2.3 节、`README.md` 采集模式段 + 学习与记忆段

## 待办 / 可选

- [ ] 提交上述未提交改动（等待用户明确说“提交”）
- [ ] 分支合回 main / 推送 GitHub（等待用户指示）
- [ ] education 分类可灰度开启 `semantic_dedup=true` 实跑

## 常用命令

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
.venv\Scripts\python.exe scripts\show_collect.py <collect.json>
.venv\Scripts\python.exe scripts\run_learning.py --target <t> --target-type <ty> --collect <collect.json> --no-write
```

## 核心约束

- 代码不直接调用 LLM；AI 产物只作为 JSON 参数传入，代码只规范化消费
- 策略模板 / strategy 只含 FOFA/Quake query，禁止 dns/real_ip/alive_probe 任务
- “已确认可达”只由本轮 alive_probe(`200/302/401` + 有意义标题) 判定；单源只能待验证
- 输出路径锚定 `PROJECT_ROOT` / `OUTPUT_DIR`；`strategies/` 扁平，每类一个 JSON
- `feature_store.py` 保持纯函数；外部依赖通过参数/回调注入
- 不读 `.env`，不输出 secret，不存 body 全文；测试用 unittest，不加依赖
