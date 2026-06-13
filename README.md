<div align="center">

# 🛰️ Guanlan · 观澜

**面向已授权场景的 · 智能体驱动 · 资产测绘与攻击面盘点工具**

给一个域名，它自动 **采集 → 验证 → 甄别归属 → 出报告**，
只陈述侦察事实与核查建议，**不生成 exploit / payload / 绕过步骤**。

`OSINT 聚合`　·　`确定性验证`　·　`AI 业务语义分类`　·　`离线资产架构图`　·　`AI 可读攻击面清单`

> ⚠️ 项目处于 **beta** 阶段，遇到问题欢迎反馈。

</div>

---

## 📷 概览

| 输入目标 | 等待结果 | 资产报告 |
|:---:|:---:|:---:|
| ![输入目标](./img/cc3.png) | ![等待结果](./img/cc.png) | ![资产报告](./img/cc2.png) |

---

## ✨ 特性一览

- 🤖 **AI 自主运营**：AI Agent 编排 Skill + MCP 跑完全链路，**代码永不直接调用 LLM**——AI 只产出 JSON，代码只做校验/规范化/消费/兜底。
- 🔒 **可复现 · 可审计**：可达性分层、去重、归属判定、报告渲染全是确定性纯函数，相同输入必得相同输出。
- 🛰️ **多源测绘聚合**：FOFA / Quake / 0.zone / Hunter 并行采集，统一归一为 Asset，按 `canonical_key` 合并去重。
- ✅ **确定性可达性分层**：「已确认可达」只认本轮 `alive_probe`（状态码 200/302/401 且标题有意义），测绘单源只能是「待验证」。
- 🎯 **真实归属甄别**：旁站 / 泛解析 / VPN 隧道 / 同源簇分而治之，对抗测绘平台的关联噪声。
- 📦 **三种产物**：`report.md`（给人看）+ `asset_map.html`（离线架构图）+ `recon.json`（给下游渗透 AI 看）。
- 🚫 **不碰敏感数据**：不读 `.env`、不输出完整 secret、不存 body 全文。

---

## 🧠 核心理念

> **AI Agent 即引擎，代码只做确定性消费。**

```
   ┌──────────────────────────────────┐
   │        AI Agent（引擎）          │
   │     Claude Code / Agent SDK       │
   │   编排 Skill + 调用 MCP 工具      │
   └─────────────────┬────────────────┘
                     │   只传 JSON 参数
                     │   代码永不调 LLM
        ┌────────────┼────────────┐
        ▼            ▼            ▼
  ┌───────────┐┌───────────┐┌───────────┐
  │ strategy  ││  collect  ││  report   │   ← 3 个 MCP Server
  │  -agent   ││  -agent   ││  -agent   │
  └───────────┘└───────────┘└───────────┘
    生成 query    采集+验证    分层报告/图
```

每个 AI 步骤后都接一个**确定性校验器**（`validate_target_profile` / `validate_query_intents` / `validate_strategy_object` / `validate_asset_classification` / `validate_recon`）；校验不过即回退到模板/兜底分类，**链路永不中断**。系统**不含学习/记忆**——每轮纯采集、不依赖历史经验，分析交给下游已授权的渗透 AI。

---

## 🔄 采集流程

```
  目标域名
     │
     ▼
  ① strategy-agent ── AI 专家组生成 query（FOFA/Quake/0.zone/Hunter）
     │                 · 确定性语法 linter 把关（引号/括号/字段白名单/scope/size≤100）
     │                 · 失败回退静态模板 strategies/<category>.json
     │   query-only strategy
     ▼
  ② collect-agent ─── 多源并行采集
     │                 → normalizers   每平台 → 统一 Asset
     │                 → merge         canonical_key 去重 + max_assets 截断
     │                 → DNS           dnsx / socket 解析
     │                 → cdncheck      判 CDN / WAF / 云边缘
     │                 → real_ip       回溯 CDN 源站
     │                 → alive_probe   httpx_probe / service_probe 分流存活探测
     │                 → semantic      TLS / WAF / 多源研判 + 可达性重算
     │                 → 候选裁定       旁站(org-scope) / 威胁情报(ZeroZone) / 泛解析 / VPN 隧道
     │   collect JSON
     ▼
  ③ report-agent ──── 确定性可达性分层 + AI 业务语义分类（两者正交）
     │
     ├──▶ report.md       分层报告 + 文本架构树
     ├──▶ asset_map.html  离线单文件资产架构图（不联网/不依赖框架）
     └──▶ recon.json      AI 可读攻击面清单 ──▶ 下游已授权渗透 AI
```

---

## 📊 报告分层

确定性可达性分层，与 AI 业务语义分类**正交**（一个回答「能不能访问」，一个回答「是什么业务」）：

```
  ✅ 已确认可达   本轮 alive_probe 命中：状态码 200/302/401 且标题有意义
  🟡 待验证       测绘平台单源 / WAF 拦截 / 已尝试但未成功确认
  ⛔ 低质量       404 / 非 WAF 403 / 证书 SAN 不匹配 / 明显错误页与噪声
```

> 已取消「高/低价值」资产划分：所有资产按 **业务类目 + 归属** 平铺，价值由人工判断（信息全面性优先）。SSO/VPN/Admin/API 等仍是业务语义类目，但不构成价值高低分层。

---

## 🚀 快速开始

### 1️⃣ 准备环境

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe main.py --check-env
```

建议另装这些外部工具（缺失时对应能力降级）：

| 工具 | 用途 |
|---|---|
| `dnsx` | 批量 DNS 解析 |
| `cdncheck` | CDN / WAF / 云边缘识别 |
| ProjectDiscovery `httpx` | HTTP 存活探测 |

### 2️⃣ 配置凭证（系统环境变量，不读 `.env`）

```text
FOFA_EMAIL · FOFA_KEY · QUAKE_TOKEN · ZEROZONE_KEY_ID · QIANXIN_HUNTER_API_KEY
```

> Hunter 也兼容 `QAX_HUNTER_API_KEY` / `QIANXIN_HUNTER_KEY`。用 `setx` 新增变量后记得重启终端或 MCP 进程。

### 3️⃣ 选择采集模式 · `apps/config/config.ini`

```ini
[collect_agent]
dev = true     # true=开发/调试输出   false=full 输出
```

> CLI 和 MCP 都不用传 `mode`，只改这个配置即可。

### 4️⃣ 运行采集

```powershell
# 单目标
.venv\Scripts\python.exe main.py --target example.com

# 指定目标类型（决定使用哪个静态策略模板）
.venv\Scripts\python.exe main.py --target example.com --target-type education

# 使用已生成策略
.venv\Scripts\python.exe main.py --target example.com --strategy output/strategy_agent/generated/example.com.iterated.json
```

采集结果写入 `output/collect_agent/{dev_results,full_results}/`。

### 5️⃣ 查看摘要 / 生成报告

```powershell
# 摘要（不要直接 cat 大 JSON）
.venv\Scripts\python.exe scripts\show_collect.py output/collect_agent/full_results/example.com_*.json
```

通过 MCP 使用时的推荐顺序：

```
check_env → run_collect → read_collect_json → generate_report → read_report
```

报告产物统一收敛在 `output/report_agent/<target>/`：`report.md` · `asset_map.html` · `summary.json` · `recon.json`。

---

## 🗂️ 目录结构

```
agents/              三个 Agent
  collect_agent/       采集编排 + 验证链路
  strategy_agent/      query 策略生成（AI 专家组 + 静态模板兜底）
  report_agent/        报告 / 资产图 / recon 渲染
osint_ai/
  collectors/          各平台采集器 + 验证器(dns/cdncheck/real_ip/alive_probe/...)
  normalizers/         各平台归一 + merge/cluster/wildcard/vpn_fold/bridge
  ai/                  report_writer / semantic_cleaner / recon / 校验器（均不调 LLM）
  schemas.py           统一 Asset / Task 模型与策略安全字段
osint_mcp/             三个 MCP server 封装（collect / strategy / report）
strategies/            各目标分类的 query-only 策略模板
asset-mapping-viz/     通用「资产测绘可视化」Skill（离线 HTML 模板）
```

---

## 🔍 验证命令

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

---

## 📎 更多文档

| 文档 | 内容 |
|---|---|
| `README_ROBOT.md` | AI / Agent 接手说明 |
| `CLAUDE.md` | Claude / Codex 执行手册 |
| `docs/API.md` | 测绘平台字段参考 |
| `docs/help.md` | 外部工具与配置帮助 |

---

## ⚖️ 合规声明

Guanlan 仅用于**已授权**的资产盘点、暴露面梳理与防御性安全研究。它只做被动 OSINT 聚合与轻量验证，**只陈述侦察事实，不含任何攻击载荷**。使用者须确保对目标拥有合法授权，并遵守当地法律法规。
