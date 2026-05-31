# 当前交接快照

> 单一事实源。接手时先读这一份，不要重新扫描全项目。完成工作后只更新“状态 / 最近完成 / 动态默认源策略 / 待办 / 核心约束”，保持一屏内能读完。

## 状态

- 日期：2026-06-01
- 当前分支：`main`
- 远端状态：`origin/main` 已更新到当前 `main`
- 最新提交：以 `git log -1 --oneline` 为准
- 功能分支：`feat/strategy-flatten-and-term-dedup` 与 `main` 指向同一提交
- 当前基线：`141` 个单元测试通过，`compileall` 通过
- 文档状态：`CLAUDE.md`、`README.md`、`agents/strategy_agent/README.md`、本文件已同步零零信安 / Hunter / 动态默认源策略说明

## 架构方向

- 项目目标是“由智能体自主运营的信息收集系统”。
- 运行时的大语言模型就是智能体本身，例如 Claude Code / Agent SDK；代码内部不直接调用大语言模型接口。
- 代码保持确定性，只负责校验、规范化、兜底、采集、验证、学习和报告。
- 智能体和技能产物只作为 JSON 参数传入代码；采集凭证留在运行环境中，智能体不读取、不输出、不保存密钥。

## 最近完成

- `main` 已快进覆盖原功能分支内容，并推送到 GitHub。
- 新增 0.zone / 零零信安采集器：`osint_ai/collectors/zerozone.py`。
- 新增奇安信鹰图 / Hunter 采集器：`osint_ai/collectors/hunter.py`，接口域名为 `api.hunter.how`。
- 新增独立代理模块：`osint_ai/proxy.py`。当前只服务 Hunter，后续可扩展为代理池或随机代理。
- 分发器、工作池、结构校验、MCP 环境检查、环境摘要均已接入 `zerozone`。
- 分发器、工作池、结构校验、MCP 环境检查、环境摘要均已接入 `hunter`。
- 策略模板和确定性兜底策略都已支持动态默认源策略。
- `strategy_generator.generate_tasks()` 不再硬编码 FOFA/Quake，改为调用 `query_builder.expand_intent()`。
- `HINT_COLLECTORS` 已加入 `zerozone`，策略侧不再遗漏零零信安。
- 新增 `query_generation` 技能，用于让智能体按 FOFA / Quake / 0.zone / Hunter 平台语法生成最终查询语句。
- 开发模式查询基准已允许 `fofa`、`quake`、`zerozone`、`hunter`。
- 新增测试：
  - `tests/test_zerozone_collector.py`
  - `tests/test_hunter_collector.py`
  - `tests/test_proxy_config.py`
  - `tests/test_strategy_generator.py`
  - `tests/test_query_builder.py` 中补充 zerozone 方言和动态默认源测试
  - `tests/test_strategy_library.py` 中补充配置 key 后包含 zerozone 的模板展开测试

## 动态默认源策略

动态默认源策略是“策略生成阶段的默认采集源选择规则”，不是业务策略，也不是安全策略。

规则如下：

```text
当前运行进程读不到 ZEROZONE_KEY_ID 和奇安信鹰图 / Hunter key -> 默认双源：fofa + quake
当前运行进程能读到 ZEROZONE_KEY_ID -> 在基础双源上追加 zerozone
当前运行进程能读到奇安信鹰图 / Hunter key -> 在基础双源上追加 hunter
两个 key 都存在 -> 默认四源：fofa + quake + zerozone + hunter
```

为什么这样设计：

- FOFA 和 Quake 是基础默认源，始终保留。
- 零零信安需要 `ZEROZONE_KEY_ID`；没有密钥时生成 zerozone 任务只会被跳过，产生无效任务和噪音。
- 奇安信鹰图 / Hunter 需要 key；优先读取 `HUNTER_API_KEY`，兼容 `QAX_HUNTER_API_KEY` / `HUNTER_KEY` / `HUNTER_TOKEN`。没有密钥时生成 hunter 任务只会被跳过，产生无效任务和噪音。
- 有密钥时自动加入 zerozone，提高资产覆盖面。
- 有 Hunter 密钥时自动加入 hunter，提高资产覆盖面。
- 没密钥时自动回落到双源，保持采集稳定。

影响范围：

- `query_builder.default_intent_collectors()`
- `query_builder.expand_intent(..., collectors=None)`
- `query_builder.expand_intents(..., collectors=None)`
- 意图模板渲染后的默认任务展开
- `strategy_generator.generate_tasks()` 的确定性兜底任务生成

不影响范围：

- 显式传入 `collectors` 的调用；显式参数优先，不读环境。
- 手写策略文件中已经存在的 `zerozone` 任务。
- 手写策略文件中已经存在的 `hunter` 任务。
- 零零信安采集器本身是否可用。
- Hunter 采集器本身是否可用。
- 后置 DNS / real_ip / alive_probe 验证流程。
- `check_env` 的含义；它只检查当前项目运行进程能否读到环境变量。

关键理解：

- `ZEROZONE_KEY_ID` 必须配置在启动项目、MCP 或 `cc` 的当前运行环境中。
- 奇安信鹰图 / Hunter key 必须配置在启动项目、MCP 或 `cc` 的当前运行环境中，推荐变量名为 `HUNTER_API_KEY`。
- Hunter 代理只看 `apps/config/config.ini` 的 `[proxy.hunter] enabled`；开关为 `true` 时才通过 `osint_ai.proxy` 读取 SOCKS5 配置。
- Hunter 代理配置只影响 Hunter，不影响 FOFA、Quake、zerozone、DNS、real_ip、alive_probe。
- 写在 `.env` 文件里不会自动生效，因为当前项目不加载 `.env`。
- `check_env` 检查的是“项目进程的运行环境”，不是项目文件里是否保存了 key。

## 常用验证命令

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

快速验证动态默认源：

```powershell
python -c "from agents.strategy_agent.strategy_generator import generate_tasks; print([t['collector'] for t in generate_tasks('example.com')])"
```

期望结果：

- 未配置 `ZEROZONE_KEY_ID`：`['fofa', 'quake']`
- 已配置 `ZEROZONE_KEY_ID`：`['fofa', 'quake', 'zerozone']`
- 已配置奇安信鹰图 / Hunter key：`['fofa', 'quake', 'hunter']`
- 两者都配置：`['fofa', 'quake', 'zerozone', 'hunter']`

## 核心约束

- 代码不直接调用大语言模型。
- 策略只允许包含 FOFA / Quake / zerozone / hunter 查询任务。
- 策略中禁止包含 `dns`、`real_ip`、`alive_probe` 任务；这些由 collect-agent 在采集后统一执行。
- “已确认可达”只能由本轮 `alive_probe` 判定，通常要求状态码 `200/302/401` 且标题有意义。
- FOFA / Quake / zerozone / hunter 单源结果只能作为候选资产或待验证资产。
- 输出路径锚定项目根目录，不依赖当前 shell 工作目录。
- 不读取 `.env`。
- 不输出密钥。
- 不保存响应正文全文。
- 测试使用 `unittest`，不额外增加测试框架依赖。

## 待办

- 用一个真实目标实跑三源策略，确认 zerozone 返回结果能正常进入后置 DNS / real_ip / alive_probe。
- 用一个真实目标实跑 Hunter 策略，确认 Hunter 返回结果能正常进入后置 DNS / real_ip / alive_probe。
- 如需长期使用 zerozone，确保启动 `cc`、MCP 或 Python 进程前，当前运行环境已经配置 `ZEROZONE_KEY_ID`。
- 如需长期使用奇安信鹰图 / Hunter，确保启动 `cc`、MCP 或 Python 进程前，当前运行环境已经配置 Hunter key。
- 可选：用 `query_builder` 字段表实现一层确定性的智能体查询语法检查器。
- 可选：灰度开启 education 分类的 `semantic_dedup=true` 并实跑评估。
