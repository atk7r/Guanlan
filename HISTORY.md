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
