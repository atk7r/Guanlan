# OSINT AI 帮助文档 · 环境配置

本文档说明如何从零把 OSINT AI 项目跑起来：环境准备、依赖安装、采集凭证配置、运行参数与验证。
操作手册看 `CLAUDE.md`，当前进度看 `HANDOFF.md`，本文只讲**环境配置**。

> 关键原则：项目**不读 `.env` 文件**。所有采集凭证必须配置在**启动项目 / MCP / Claude Code 的当前运行进程环境变量**里，否则 `check_env` 读不到、采集会跳过对应源。

---

## 1. 前置依赖

| 项 | 要求 | 说明 |
| --- | --- | --- |
| 操作系统 | Windows / Linux / macOS | 当前主用 Windows 11 + PowerShell |
| Python | 3.10 及以上 | `mcp[cli]` 依赖要求 |
| 虚拟环境 | 必需 `.venv` | 项目固定用 `.venv\Scripts\python.exe`（Windows） |
| pdhttpx | 必装核心依赖 | ProjectDiscovery httpx CLI，web 探活依赖它产出状态码、标题、favicon、TLS 与 CDN/WAF 信息 |
| cdncheck | 可选增强工具 | ProjectDiscovery cdncheck CLI，统一判断 IP 是否属于 CDN/WAF/Cloud；缺失时回退手写规则 |
| dnsx | 可选增强工具 | ProjectDiscovery dnsx CLI，批量解析 A/CNAME（CNAME 比 socket 可靠）；缺失时回退 socket 解析 |

---

## 2. 创建虚拟环境并安装依赖

Windows PowerShell：

```powershell
# 在项目根 F:\Codex\osint_ai 下
python -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

`requirements.txt` 依赖：

```text
httpx[socks]>=0.27.0   # HTTP 客户端 + SOCKS 代理支持
socksio>=1.0.0         # Hunter SOCKS5 代理依赖
mcp[cli]>=1.27.1       # MCP server 运行时
pandas                 # 批量目标 / 数据处理
openpyxl               # Excel 读取
chardet                # 编码探测
```

---

## 2.1 探活工具 pdhttpx（ProjectDiscovery httpx）

`alive_probe` 存活探测由外部工具 **ProjectDiscovery httpx**（Go 命令行工具）完成，项目通过子进程调用它一次拿到状态码、标题、Server、favicon、TLS SAN 与 CDN/WAF 判定。封装代码在 `osint_ai/collectors/httpx_probe.py`，工具本体**不在仓库里，需自行安装**。

> 三个同名物别混：①`requirements.txt` 的 `httpx[socks]` 是 **Python 库**（给 FOFA/Quake/Hunter API 发请求用）；②该库自带一个 `httpx` 命令；③本节的 **pd httpx** 是 ProjectDiscovery 的 Go 工具。项目默认把它叫 `pdhttpx`，就是为了避开和 ②重名冲突。

### 安装（任选一种）

方式 A — 用 Go 安装（需先装 Go）：

```powershell
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
# 默认装到 %USERPROFILE%\go\bin\httpx.exe
```

方式 B — 下载预编译二进制：
从 `https://github.com/projectdiscovery/httpx/releases` 下载对应平台压缩包，解压得到 `httpx.exe`（Windows）。

### 让项目找到它（任选一种）

项目查找顺序：先读环境变量 `HTTPX_PD_PATH`，没有就在 PATH 里找名为 `pdhttpx` 的可执行文件。

- **推荐：用 `HTTPX_PD_PATH` 直接指向二进制**（不用改名，最省事）：
  ```powershell
  $env:HTTPX_PD_PATH = "$env:USERPROFILE\go\bin\httpx.exe"
  # 永久：setx HTTPX_PD_PATH "%USERPROFILE%\go\bin\httpx.exe"
  ```
- **或：把二进制改名为 `pdhttpx.exe` 放进 PATH**（刻意不叫 `httpx`，避免和 Python httpx 库的 CLI 冲突）。

### 验证

```powershell
# 看项目能否找到（PATH 命中时返回路径）
(Get-Command pdhttpx).Source
# 或直接看环境检查结果里的 httpx_cli_available 字段
.venv\Scripts\python.exe main.py --check-env
```

`check_env` 返回的 `httpx_cli_available = true` 表示已就绪。

### 缺失影响

**必修项**。未安装时 `httpx_cli_available = false`，环境检查会显著提示：web 探活不可用，`httpx_probe` 会按既有契约返回空结果并把目标标记为不可达，因此「已确认可达」资产会全部缺失。安装后存活探测才能拿到 CDN/WAF/favicon/TLS 等核心证据。

---

## 2.2 CDN 判断工具 cdncheck（ProjectDiscovery cdncheck）

`cdncheck` 是 ProjectDiscovery 的独立 CLI，用来判断 IP 是否属于已知 CDN / WAF / Cloud 网段。项目在探活前批量调用它统一校正 DNS / real_ip 阶段的 CDN 判断；它和 pdhttpx 的 `-cdn` 使用同源能力，因此能让前置 CDN 判断与 web 探活结果保持同一口径。

### 安装（任选一种）

方式 A — 用 Go 安装（需先装 Go）：

```powershell
go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
# 默认装到 %USERPROFILE%\go\bin\cdncheck.exe
```

方式 B — 下载预编译二进制：
从 `https://github.com/projectdiscovery/cdncheck/releases` 下载对应平台压缩包，解压得到 `cdncheck.exe`（Windows）。

### 让项目找到它（任选一种）

项目查找顺序：先读环境变量 `CDNCHECK_PATH`，没有就在 PATH 里找名为 `cdncheck` 的可执行文件。

```powershell
$env:CDNCHECK_PATH = "$env:USERPROFILE\go\bin\cdncheck.exe"
# 永久：setx CDNCHECK_PATH "%USERPROFILE%\go\bin\cdncheck.exe"
```

或把 `cdncheck.exe` 所在目录加入 PATH。

### 验证

```powershell
# 看系统能否找到
(Get-Command cdncheck).Source

# 看真实输出字段（用于排查版本差异）
"1.1.1.1" | cdncheck -json

# 或直接看环境检查结果里的 cdncheck_cli_available 字段
.venv\Scripts\python.exe main.py --check-env
```

`check_env` 返回的 `cdncheck_cli_available = true` 表示已就绪。

### 缺失影响

**非致命**。未安装时 `cdncheck_cli_available = false`，环境检查只给 warning；采集仍会回退到项目内置的确定性手写 CDN 规则，覆盖面较窄但不影响主流程运行。安装后 DNS / real_ip 阶段的 CDN/WAF/Cloud 判断会自动升级为 cdncheck 口径。

---

## 2.3 DNS 解析工具 dnsx（ProjectDiscovery dnsx）

`dnsx` 是 ProjectDiscovery 的独立 DNS CLI，批量解析 host 的 A / CNAME。标准库 `socket` 的 CNAME（`gethostbyname_ex` 的 aliases）在很多系统上拿不到真正的 CNAME 链，而同源簇 cluster 的「第三方托管」判定依赖可靠 CNAME；dnsx 与 pdhttpx / cdncheck 同家族，给出可靠 CNAME。

### 安装（任选一种）

方式 A — 用 Go 安装（需先装 Go）：

```powershell
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
# 默认装到 %USERPROFILE%\go\bin\dnsx.exe
```

方式 B — 下载预编译二进制：
从 `https://github.com/projectdiscovery/dnsx/releases` 下载对应平台压缩包，解压得到 `dnsx.exe`（Windows）。

### 让项目找到它（任选一种）

项目查找顺序：先读环境变量 `DNSX_PATH`，没有就在 PATH 里找名为 `dnsx` 的可执行文件。

```powershell
$env:DNSX_PATH = "$env:USERPROFILE\go\bin\dnsx.exe"
# 永久：setx DNSX_PATH "%USERPROFILE%\go\bin\dnsx.exe"
```

或把 `dnsx.exe` 所在目录加入 PATH。

### 验证

```powershell
(Get-Command dnsx).Source
"example.com" | dnsx -json -a -cname -silent
.venv\Scripts\python.exe main.py --check-env
```

`check_env` 返回的 `dnsx_cli_available = true` 表示已就绪。

### 缺失影响

**非致命**。未安装时 `dnsx_cli_available = false`，环境检查只给 warning；DNS 解析回退标准库 socket（A 记录正常，CNAME 可能不全，影响同源簇判定完整度），不影响主流程运行。安装后 verify 阶段对所有 host 一次性批量解析，CNAME 更可靠。

---

## 3. 采集凭证（环境变量）

`check_env`（`runtime/system_detect.py`）按下表检测各源是否就绪。**没配的源在采集时自动跳过**，不会报错，但会减少召回。

| 采集源 | 必需环境变量 | 就绪条件 |
| --- | --- | --- |
| FOFA | `FOFA_EMAIL` + `FOFA_KEY` | 两者都有 |
| Quake | `QUAKE_TOKEN` | 有 token |
| 0.zone（零零信安） | `ZEROZONE_KEY_ID` | 有 key id |
| 奇安信鹰图 / Hunter | `QIANXIN_HUNTER_API_KEY`（推荐） | 有 key |

Hunter 密钥变量名兼容（按优先级）：`QIANXIN_HUNTER_API_KEY` → `QAX_HUNTER_API_KEY` → `QIANXIN_HUNTER_KEY`。
**不再使用**通用名 `HUNTER_API_KEY` / `HUNTER_KEY` / `HUNTER_TOKEN`。

### 配置方法（PowerShell）

当前会话临时生效（关窗失效）：

```powershell
$env:FOFA_EMAIL = "you@example.com"
$env:FOFA_KEY   = "your_fofa_key"
$env:QUAKE_TOKEN = "your_quake_token"
$env:ZEROZONE_KEY_ID = "your_zerozone_key_id"
$env:QIANXIN_HUNTER_API_KEY = "your_hunter_key"
```

永久生效（写入用户环境变量，需重开终端）：

```powershell
setx FOFA_EMAIL "you@example.com"
setx QUAKE_TOKEN "your_quake_token"
# 注意：setx 设的变量在当前已开窗口不生效，需新开终端 / 重启 MCP server
```

> 动态源策略：未配 `ZEROZONE_KEY_ID` / Hunter key 时，策略只生成 `fofa + quake` 双源；配上后自动追加对应源。详见 `HANDOFF.md` 的「动态源策略」。

---

## 4. Hunter 代理（可选）

仅 Hunter collector 读取，其他源不受影响。开关在 `apps/config/config.ini` 的 `[proxy.hunter]`，**地址 / 账号 / 密码从环境变量读取**，不写进配置文件。

```ini
[proxy.hunter]
enabled = true
scheme = socks5
```

代理环境变量：

```powershell
$env:HUNTER_PROXY_HOST     = "127.0.0.1"
$env:HUNTER_PROXY_PORT     = "1080"          # 默认 1080
$env:HUNTER_PROXY_USERNAME = "user"          # 兼容 HUNTER_PROXY_USER
$env:HUNTER_PROXY_PASSWORD = "pass"          # 兼容 HUNTER_PROXY_PASS
```

`enabled = true` 但未配 `HUNTER_PROXY_HOST` 时，自动回退直连，不会卡在无效代理上。

---

## 5. config.ini 运行参数

文件：`apps/config/config.ini`

```ini
[collect_agent]
dev = false              # true=dev workflow，false=full workflow；CLI/MCP 都不传 mode

[collect_agent.dev]      # dev 模式采集参数
probe_workers = 10       # 探活并发数
http_timeout = 5
asset_timeout = 5
enable_favicon = true
max_assets = 200         # 按唯一 canonical_key 截断（截断发生在探活前）

[collect_agent.full]     # full 模式采集参数（同上）
...

[learning]
auto_learn = false       # true=CLI 采集后自动触发 learning/memory；MCP 不受影响

[proxy.hunter]
enabled = true           # Hunter 代理开关（见上一节）
scheme = socks5

[strategy_memory]
surface_normalize = true          # 表层归一化（大小写/全半角/版本尾巴）
semantic_dedup = false            # AI 语义残并，默认关、灰度开
semantic_dedup_min_confidence = 0.85
```

---

## 6. MCP server 注册

`.mcp.json`（项目根）已注册 5 个 server，Claude Code 在项目根启动时自动加载：

| server | 模块 |
| --- | --- |
| `collect-agent` | `osint_mcp.collect_server.server` |
| `report-agent` | `osint_mcp.report_server.server` |
| `strategy-agent` | `osint_mcp.strategy_server.server` |
| `strategy-learning-agent` | `osint_mcp.learning_server.server` |
| `strategy-memory-agent` | `osint_mcp.memory_server.server` |

每个 server 都用 `.venv\Scripts\python.exe` 启动，`cwd` 锁定项目根。

> 重要：MCP server 是常驻进程。**改了 Python 代码或环境变量后，需重启对应 server 才生效**。

---

## 7. 验证环境

配置完成后，先验证：

```powershell
# 环境检查（脱敏摘要：各源是否就绪、venv、httpx、输出目录可写）
.venv\Scripts\python.exe main.py --check-env

# 全量单元测试
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"

# 语法编译检查
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

`check_env` 会返回各源 `*_configured` 状态、`venv`、`httpx_installed`、`httpx_cli_available`、`output_writable` 等。任一采集源 `configured=false` 表示对应环境变量没读到。

---

## 8. 常用命令

```powershell
# 单目标采集
.venv\Scripts\python.exe main.py --target example.com
.venv\Scripts\python.exe main.py --target example.com --target-type education

# 使用已生成策略
.venv\Scripts\python.exe main.py --target example.com --strategy output\strategy_agent\generated\example.com.iterated.json

# 读取采集结果摘要（不要直接 cat 大 JSON）
.venv\Scripts\python.exe scripts\show_collect.py <collect_json_path>

# 学习入库（采集后单独执行）
.venv\Scripts\python.exe scripts\run_learning.py --target <t> --target-type <ty> --collect <collect_json_path>
```

报告生成走 MCP / skill 链路，见 `CLAUDE.md §2.1`（默认必跑 AI 资产分类）。

---

## 9. 安全与约束提醒

- 不读 `.env`；凭证只在运行进程环境变量里。
- 不输出完整 secret，不保存响应正文全文。
- 输出路径锚定项目根（`PROJECT_ROOT` / `runtime.config.OUTPUT_DIR`），不依赖当前工作目录。
- 代码不直接调用大语言模型；AI/skill 产物只作为 JSON 参数传入，代码只做校验、规范化、消费。
- 策略只允许 FOFA / Quake / 0.zone / Hunter query；禁止把 `dns` / `real_ip` / `alive_probe` 写进策略。
