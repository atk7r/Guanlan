# HANDOFF — 当前交接快照

> 这是 Codex ↔ Claude 来回切换的**单一事实源**。切回来先读这一个文件，不要重扫全项目。
> 谁干完活谁更新本文件（只更新"状态/进行中/待办"，保持一屏）。

## 状态（截至 2026-05-30）
- 分支：`feat/strategy-flatten-and-term-dedup`（main 停在 `2c9da3b`，未合并）
- 已提交 commit：`8598578` 扁平化 / `6374e68` term 级去重 /
  `b1fe132` query_builder 字段对齐+AI 残并接通+回填工具 / `d1eefce` 核心测试+e2e+HANDOFF
- 测试：**105 passed**；`compileall` 通过

## 未提交改动（工作区，按要求暂不提交）
- 新增：`scripts/show_collect.py`（utf-8 安全读采集摘要）、
  `agents/strategy_learning_agent/workflow.py`（独立学习+记忆工作流）、
  `scripts/run_learning.py`（启动 CLI）、`tests/test_learning_workflow.py`
- 改：`CLAUDE.md`（新增「节省 token」硬规则段）、`HANDOFF.md`
- 删：`HISTORY.md`（流水账冗余，进度统一由 git log + 本文件承载）

## 刚完成（读取卡顿修复 B/C/E + 学习记忆独立工作流 + 文档清理）
- B：`scripts/show_collect.py` 一行读采集摘要（固定 utf-8、只读 summary+筛过子集，不灌全量 assets）
- C/E：纪律——不在后台任务通知瞬间并发读同一 JSON；已写进记忆 working-discipline + CLAUDE.md
- 学习/记忆独立化：`run_learning_workflow()` + `scripts/run_learning.py`（`--no-write` 出残差提案）
- 已对清华 collect 实跑写入 `education-lessons.json`（title=清华大学 等 25 词，sample_runs=2）
- 删除 HISTORY.md：进度记录去重，统一到 git log（历史）+ HANDOFF.md（当前）

## 待办 / 可选
- [ ] 提交上述未提交改动（**等用户明确说"提交"**）
- [ ] 分支合回 main / 推送 GitHub（等用户指示）
- [ ] education 种类灰度开 `semantic_dedup=true` 实跑

## 常用命令（读结果 / 学习入库）
```
.venv\Scripts\python.exe scripts\show_collect.py <collect.json>
.venv\Scripts\python.exe scripts\run_learning.py --target <t> --target-type <ty> --collect <collect.json>
.venv\Scripts\python.exe scripts\run_learning.py ... --no-write   # dry-run，只出残差归一化提案
```

## 核心约束（任何改动必须遵守）
- 代码不直接调 LLM；AI 产物作为参数传入，代码只规范化消费
- 策略模板/strategy 只含 FOFA/Quake query，禁 dns/real_ip/alive_probe 任务
- "已确认可达"只由本轮 alive_probe(200/302/401+有意义标题) 判定；单源只能"待验证"
- 输出路径锚定 PROJECT_ROOT / OUTPUT_DIR；strategies/ 扁平（每种类一个 json）
- feature_store.py 保持纯函数，外部依赖以参数/回调注入
- 不读 .env、不输出 secret、不存 body 全文；测试用 unittest，不加依赖

## 验证命令
```
cd F:\Codex\osint_ai
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```
