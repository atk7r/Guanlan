# OSINT AI

`osint_ai` 是一个面向授权场景的资产采集与报告工具。你给它目标域名，它会从测绘平台采集资产、做基础验证，并生成 Markdown 报告和 HTML 资产图。

当前项目仍处于 beta 阶段，遇到问题可以反馈。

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

## 4. 生成报告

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


## 5. 常用验证命令

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

## 6. 更多说明

- AI / Agent 接手说明：`README_ROBOT.md`
- Claude / Codex 执行手册：`CLAUDE.md`
- 当前分支交接快照：`HANDOFF.md`
- 平台字段参考：`docs/API.md`
- 外部工具帮助：`docs/help.md`
