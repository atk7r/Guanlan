# HANDOFF — 当前交接快照

> 这是 Codex ↔ Claude 来回切换的**单一事实源**。切回来先读这一个文件，不要重扫全项目。
> 谁干完活谁更新本文件（只更新"状态/进行中/待办"，保持一屏）。

## 状态（截至 2026-05-30）
- 分支：`feat/strategy-flatten-and-term-dedup`（main 停在 `2c9da3b`，未合并）
- 已提交 commit：
  - `8598578` 策略目录扁平化（每种类一个 json）
  - `6374e68` 特征库 term 级去重（表层 + AI 两层）
- 测试：**100 passed**；`compileall` 通过

## 未提交改动（工作区，按要求暂不提交）
- 改：`CLAUDE_MCP.md`、`HISTORY.md`、`osint_ai/collectors/query_builder.py`、
  `osint_mcp/learning_server/{server,tools}.py`、`tests/test_query_builder.py`
- 新增：`scripts/backfill_feature_store_canonical.py` +
  `tests/test_{alive_probe,backfill_feature_store_canonical,collect_dev_dry_run,learn_and_propose,learner,report_writer,scorer,semantic_cleaner}.py`

## 刚完成（Codex 会话十~十三 + 收口）
- 端到端 dry-run 回归（mock 网络）；query_builder 字段对齐特征库；
  learner/scorer/alive_probe 测试；feature_store 历史 canonical 回填工具；
  AI 残并操作流程接通（`learn_and_propose_from_collect_json`）

## 待办 / 可选
- [ ] 提交上述未提交改动（**等用户明确说"提交"**）
- [ ] 分支合回 main / 推送 GitHub（等用户指示）
- [ ] education 种类灰度开 `semantic_dedup=true` 实跑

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
