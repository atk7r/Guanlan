# Guanlan

**Guanlan** 是一个面向授权场景的资产采集与报告工具。你给它目标域名，它会从测绘平台采集资产、做基础验证，并生成 Markdown 报告和 HTML 资产图。

**当前项目仍处于 beta 阶段，遇到问题可以反馈。**

## 概览

**输入目标**

![输入目标](./img/cc3.png)

**等待结果**

![等待结果](./img/cc.png)

![资产报告](./img/cc2.png)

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

报告分层含义：

- 已确认可达：本轮探活确认的资产。
- 待验证：测绘平台发现、WAF 拦截、或尚未成功确认的资产。
- 低质量：明显错误页、噪声、证书不匹配等。

高价值入口只从“已确认可达”里筛选。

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
