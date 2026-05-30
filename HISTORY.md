# 修改历史

## 2026-05-29

### 会话一：配置 .mcp.json 本地路径

**时间**：2026-05-29 15:24  
**未提交（.mcp.json 在 .gitignore 中）**

将 `.mcp.json` 中所有 server 启动路径从 Windows 路径改为 macOS 本地路径：

- `command` 从 `F:\Codex\osint_ai\.venv\Scripts\python.exe` 改为 `/Users/ccj/Downloads/osint_ai/venv/bin/python`
- 涉及 server：`collect-agent`、`report-agent`、`strategy-agent`

---

### 会话二：添加 query_builder，策略模板迁移为 intent-based 格式

**时间**：2026-05-29 16:52  
**提交**：`a53d38e` — `feat: add query_builder and migrate strategy templates to intent-based format`

#### 背景

原策略模板中，每个查询意图需要为 FOFA 和 Quake 各写一条 task，采集器越多重复越严重，扩展性差。

讨论了两个方案：
1. 按意图分组，每组内列出各采集器语法（`queries: {fofa: "...", quake: "..."}`)
2. 策略只存关键字，语法由 Python 代码自动生成

选择方案 2，理由：FOFA/Quake 语法是固定规则映射，Python 输出确定、可测试、零 token 消耗；LLM 生成有不确定性，不适合纯规则转换。

#### 新增：`osint_ai/collectors/query_builder.py`

核心设计：
- `build_query(collector, filters)` — 将抽象 filter dict 转换为采集器专属 query 字符串
- `expand_intent(intent, collectors)` — 将单个 intent 展开为多个 per-collector task
- `expand_intents(intents, collectors)` — 批量展开
- `@register(name)` 装饰器 — 注册新采集器方言，新增采集器只需实现 `_build_<name>` 并注册

支持的 filter 字段（初始版本）：

| 字段 | FOFA | Quake |
|------|------|-------|
| `domain` | `domain="{v}"` | `domain:"{v}"` |
| `title` | `title="{v}"` | `title:"{v}"` |
| `title_any` | `(title="a" \|\| title="b")` | `(title:"a" OR title:"b")` |
| `body` | `body="{v}"` | `response:"{v}"` |
| `cert` | `cert="{v}"` | `cert:"{v}"` |
| `server` | `server="{v}"` | `server:"{v}"` |
| `port` | `port="{v}"` | `port:{v}` |
| `protocol` | `protocol="{v}"` | `service:"{v}"` |
| `country` | `country="{v}"` | `country:"{v}"` |
| `ip` | `ip="{v}"` | `ip:"{v}"` |

#### 更新：`agents/strategy_agent/strategy_library.py`

`render_strategy_variables` 在变量替换后自动调用 `expand_intents`，将 `intents` 展开为 `tasks`。兼容旧的纯 `tasks` 格式（backward-compatible）。

#### 更新：策略基础模板

`strategies/base/generic.json` 和 `strategies/base/education.json` 从 tasks 格式迁移为 intents 格式：

**generic.json** — 通用模板，只保留主域名测绘 intent。

**education.json** — 教育类模板，包含三个 intent：
1. 教育机构主域名测绘（`domain`）
2. 教育类认证入口测绘补充（`domain` + `title_any`: 统一身份认证、登录、Login、SSO、CAS）
3. 教育类业务系统测绘补充（`domain` + `title_any`: 教务、图书馆、研究生、就业、VPN、管理）

#### 上线 GitHub

- 初始化 git 仓库，配置 `.gitignore`
  - 入库：`strategies/base/`（基础模板）
  - 排除：`strategies/generated/`、`strategies/reviewed/`（运行时产物）
  - 排除：`.mcp.json`、`.env`、`.DS_Store`、`.claude/`
- 创建私有仓库 `atk7r/osint-ai`
- 推送 129 个文件，完成初始提交

#### 文件变更摘要

| 文件 | 操作 |
|------|------|
| `osint_ai/collectors/query_builder.py` | 新建 |
| `agents/strategy_agent/strategy_library.py` | 更新（intents 展开逻辑） |
| `strategies/base/generic.json` | 迁移为 intents 格式 |
| `strategies/base/education.json` | 迁移为 intents 格式 |
| `.gitignore` | 新建（排除敏感和运行时文件） |
| `CLAUDE.md` | 新建（Claude Code 使用说明） |
| `CLAUDE_MCP.md` | 新建（MCP 强制执行规范） |
| `DEVELOPMENT.md` | 新建（开发参考文档） |
| `README.md` | 新建（项目说明） |
| `osint_mcp/README.md` | 新建（MCP 工具列表） |
| `agents/strategy_agent/README.md` | 新建 |
| `agents/strategy_learning_agent/README.md` | 新建 |
| `agents/strategy_memory_agent/README.md` | 新建 |
| 其余所有 `.py` 文件 | 新建（初始提交） |

---

### 会话三：补全 MD 文档 + 新增 HISTORY.md

**时间**：2026-05-29 23:xx  
**提交**：待提交

补全文档内容，新增修改历史记录：

| 文件 | 操作 |
|------|------|
| `README.md` | 补充策略模板格式章节（intent-based 格式说明、filter 字段表、新增采集器指引） |
| `DEVELOPMENT.md` | 补充 Query Builder 架构章节 |
| `agents/strategy_agent/README.md` | 补充 intent-based 模板格式章节 |
| `HISTORY.md` | 新建（本文件） |

---

## 2026-05-30

### 会话四：为 query_builder 和策略渲染补齐单元测试

**时间**：2026-05-30  
**提交**：待提交

#### 背景

`query_builder` 是上一轮新增的核心模块，选型理由正是「规则映射、输出确定、可测试」，但 `tests/` 目录此前只有空的 `__init__.py`，没有任何测试覆盖。本轮补齐测试，锁定 FOFA/Quake 方言和 intent 展开契约，并验证向后兼容。

#### 新增：`tests/test_query_builder.py`

- FOFA / Quake 方言逐字段断言（含 `port` 引号差异、`protocol→service`、`body→response`、`title_any` OR 分组、多字段连接符）。
- `build_query` 错误路径：未知采集器、空 filters、不支持的 filter 字段。
- `expand_intent` / `expand_intents`：默认采集器为 fofa+quake、size/priority/purpose 透传与默认值、指定采集器子集、批量展开数量。
- `register` 装饰器与 `supported_collectors` 排序。

#### 新增：`tests/test_strategy_library.py`

- intents 展开为 fofa+quake task，`intents` 键被消费。
- 变量替换深入到 filter 列表内部（`title_any` 中的 `{{target_name}}`）。
- `root_domain` 缺失时回退到 `root_domains[0]`。
- 展开后的 task 全部通过 `validate_strategy_tasks`。
- 向后兼容：纯 `tasks` 格式不变、`intents` 与显式 `tasks` 合并。
- 基础模板渲染：`education.json`（3 intent → 6 task）、`generic.json`。

#### 运行方式

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

31 个测试全部通过，无需新增依赖（标准库 `unittest`）。

#### 文件变更摘要

| 文件 | 操作 |
|------|------|
| `tests/test_query_builder.py` | 新建（23 个测试） |
| `tests/test_strategy_library.py` | 新建（8 个测试） |
| `HISTORY.md` | 更新（本节） |

---

### 会话五：策略目录扁平化（每个种类一个 json）

**时间**：2026-05-30  
**提交**：待提交

#### 背景

原 `strategies/` 有三层（`base/` 种类模板、`generated/` 按目标生成、`reviewed/` 按目标审核），一个目标会裂成 raw/query_tasks/iterated/reviewed 多份文件，目录过于复杂。决定彻底扁平：`strategies/` 下每个种类只放一个模板，采集按 target_type 直接读取。

#### 目录变更

- 删除 `strategies/base/`、`strategies/generated/`、`strategies/reviewed/`（含 mokwon.ac.kr 样本）。
- `strategies/` 根目录下每个种类一个模板：`generic.json`、`education.json`、`enterprise.json`（新）、`government.json`（新）、`healthcare.json`（新）、`research.json`（新）。
- MCP 生成的迭代策略改写到运行产物目录 `output/strategy_agent/generated/`（受 `output/` gitignore 覆盖）。

#### 采集解析改动（dev / full / batch 统一）

无 `--strategy` 时：按 target_type 读 `strategies/<种类>.json` → 渲染 `{{root_domain}}` → 展开 intents；未知种类回退 `generic`，模板缺失再回退内置 `generate_tasks`。

- 新增 `strategy_library.build_tasks_from_template(target, target_type)`，供采集 workflow 复用。
- CLI 与 MCP 新增可选 `--target-type` / `target_type` 参数（默认 generic）。
- 移除 dev workflow 和 batch_loader 中按目标查 `strategies/reviewed/<target>.reviewed.json` 的逻辑。

#### 文件变更摘要

| 文件 | 操作 |
|------|------|
| `strategies/{generic,education,enterprise,government,healthcare,research}.json` | 种类模板上提到根目录，新增 4 个种类 |
| `strategies/base,generated,reviewed/` | 删除 |
| `agents/strategy_agent/strategy_library.py` | `BASE_STRATEGY_DIR` 指向根目录；新增 `build_tasks_from_template` |
| `agents/collect_agent/dev/workflow_dev.py` | `_load_tasks` 改用种类模板 |
| `agents/collect_agent/full/workflow_full.py` | `_load_tasks` 改用种类模板 |
| `agents/collect_agent/input/batch_loader.py` | 移除 reviewed 查找，改传 target_type |
| `apps/cli/main.py`、`agents/collect_agent/cli.py` | 新增 `--target-type` |
| `osint_mcp/collect_server/{tools,server}.py` | run_collect/run_batch_import 增加 target_type；可读目录加 output/strategy_agent |
| `osint_mcp/strategy_server/{tools,server}.py` | 生成目录改为 output/strategy_agent/generated |
| `.gitignore` | 移除 generated/reviewed 忽略规则 |
| `tests/test_strategy_library.py` | 新增 6 种类模板与 `build_tasks_from_template` 测试 |
| `CLAUDE.md`、`CLAUDE_MCP.md`、`README.md`、`osint_mcp/README.md`、`agents/strategy_agent/README.md` | 文档同步 |

35 个测试全部通过，`compileall` 通过。

---

### 会话六：策略特征库 term 级语义去重（第 1 步：确定性表层归一化）

**时间**：2026-05-30  
**提交**：待提交

#### 背景

`feature_store.update_feature_store` 按精确 `term` 字符串当 key 累加，导致同一含义的变体（`Nginx`/`nginx/1.20`、`统一认证`/`统一身份认证`）各占一个 key，`weight`/`hits` 涨不起来、学习不收敛。

设计方案：在记忆合并这道咽喉口做 term 级归一化，分两层——**表层（确定性，代码）** 与 **语义（同义，AI）**。本轮先落地第 1 步：纯确定性表层归一化，零 token、零风险，并预留 AI 残并接缝。

#### 核心原则

- **AI 提议、代码固化**：AI（第 2 步）只出 `{变体→规范key}` 映射，累加/加权/落库仍由现有确定性代码完成。
- **feature_store 保持纯函数**：term_resolver 以纯回调注入，AI 调用不进 `feature_store.py`。
- **单调 + 冻结 + 保守**：既有 canonical key 永不被重命名/拆分；只允许「新词→既有 key」。

#### 新增：`agents/strategy_memory_agent/canonicalizer.py`

- `surface_normalize(field, term)`：NFKC（全角/半角）、大小写折叠、空白折叠；技术字段（server/product/app/banner）额外去版本尾巴（`nginx/1.20`→`nginx`）、统一分隔符。**不做语义同义合并。**
- `TermResolver`：解析顺序 = 表层归一化命中既有 key/别名 → (可选 AI 残并，第 2 步) → 否则作为新 canonical。`surface=False` 时退化为恒等映射（与旧行为逐字节一致）。
- `_accept_ai_proposal`：强制冻结规则——AI 只能把新词挂到既有 canonical，不能凭空造新 canonical。

#### 改动：`feature_store.py`

- `update_feature_store(store, lessons, term_resolver=None)`：新增可选 resolver；命中后累加到 canonical，并记录 `aliases` + `alias_log`（出处可审计）。`term_resolver=None` 时行为完全等于旧版。

#### 改动：`memory_server/tools.py` + `config.ini`

- `remember_lessons` / `hints_from_lesson_data` 构建并注入 resolver。
- 新增 `[strategy_memory] surface_normalize`（默认 true）开关，容错读取，缺失/异常时回退 true。

#### 文件变更摘要

| 文件 | 操作 |
|------|------|
| `agents/strategy_memory_agent/canonicalizer.py` | 新建 |
| `agents/strategy_memory_agent/feature_store.py` | resolver 接缝 + `_record_alias` |
| `osint_mcp/memory_server/tools.py` | 构建/注入 resolver + 配置读取 |
| `apps/config/config.ini` | 新增 `[strategy_memory] surface_normalize` |
| `tests/test_canonicalizer.py` | 新建（surface_normalize + TermResolver） |
| `tests/test_feature_store_merge.py` | 新建（合并累加 + 别名 + 旧路径回归） |

51 个测试全部通过（+16），`compileall` 通过，`remember_lessons` 全链路冒烟通过（三变体→单 canonical，hits=3，别名记录）。

#### 待办（第 2 步，单独上）

- `term_canonicalizer` skill（AI 残并）+ `[strategy_memory] semantic_dedup`/置信度阈值（默认关）；接到 `TermResolver(ai_resolver=...)` 已留好的接缝。

---

### 会话七：策略特征库 term 级语义去重（第 2 步：AI 残并）

**时间**：2026-05-30  
**提交**：待提交

#### 背景

第 1 步只做确定性表层归一化，`统一认证`/`统一身份认证` 这类语义同义仍各占一个 key。第 2 步接入 AI 残并，遵循项目既有「AI/skill 在外产出 JSON → 代码消费」模式（代码从不直接调 LLM）。

#### 数据流

```text
propose_canonicalization(lessons)   ← 表层试跑，输出残差新词 + 既有 canonical
  → term_canonicalizer skill（AI）  ← 仅判断语义同义，输出 alias_map
  → remember_lessons(lessons, alias_map=...)  ← 代码按阈值+冻结消费
```

#### 改动

- `canonicalizer.py`：新增 `make_alias_map_resolver(alias_map, min_confidence)`，把 AI 产出的 `{field:{variant:{canonical,confidence}}}` 包成 `AiResolver`；放宽 `_accept_ai_proposal`（允许 AI 引入新 canonical，既有 key 因走 exact 匹配天然冻结，且代码拒绝 self/no-op 映射）。
- `memory_server/tools.py`：新增 `propose_canonicalization`；`remember_lessons`/`remember_lessons_async` 增加可选 `alias_map`；新增 `semantic_dedup` / `semantic_dedup_min_confidence` 配置读取；`_build_resolver` 仅在 `semantic_dedup=true` 且有 alias_map 时挂 AI resolver。
- `memory_server/server.py`：暴露 `propose_canonicalization`，`remember_lessons` 增加 `alias_map` 参数。
- `apps/config/config.ini`：新增 `semantic_dedup`（默认 false）、`semantic_dedup_min_confidence`（默认 0.85）。
- 新增 `agents/strategy_memory_agent/prompts/term_canonicalizer.md`（AI 契约：只判同义、只输出 JSON、宁可漏并不可错并）。
- 特征记录新增 `aliases` / `alias_log`（含 `by=surface_norm/ai` 出处）。

#### 安全/稳定护栏

- **AI 提议、代码固化**：AI 只出 alias_map，落库仍由 `update_feature_store` 确定性完成。
- **冻结**：既有 canonical 走 exact 匹配，AI 不参与；测试覆盖「AI 试图改既有 key 被忽略」。
- **保守**：仅采纳 `confidence ≥ 阈值` 的映射，低于则保持独立特征。
- **可退回**：`semantic_dedup=false`（默认）时完全等于第 1 步纯表层行为。

#### 文件变更摘要

| 文件 | 操作 |
|------|------|
| `agents/strategy_memory_agent/canonicalizer.py` | 加 `make_alias_map_resolver` + 放宽 `_accept_ai_proposal` |
| `osint_mcp/memory_server/tools.py` | `propose_canonicalization` + alias_map + 配置 |
| `osint_mcp/memory_server/server.py` | 暴露新工具/参数 |
| `apps/config/config.ini` | `semantic_dedup` / 阈值 |
| `agents/strategy_memory_agent/prompts/term_canonicalizer.md` | 新建（skill 契约） |
| `agents/strategy_memory_agent/README.md` | 文档同步 |
| `tests/test_canonicalizer.py` | +alias_map resolver / AI 路径 / 冻结 测试 |
| `tests/test_feature_store_merge.py` | +AI 残并累加测试 |
| `tests/test_memory_canonicalization_tools.py` | 新建（propose + 配置门控） |

63 个测试全部通过，`compileall` 通过，`propose → alias_map → 合并` 全链路冒烟通过（同义折叠为单 canonical，hits 累加，`by=ai` 出处记录）。
