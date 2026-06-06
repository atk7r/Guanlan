# OSINT AI

`osint_ai` 是一个面向授权场景的资产发现、验证、归一化、学习与报告项目。它把 FOFA、Quake、0.zone、奇安信鹰图 / Hunter 等测绘源的结果统一成一套资产模型，再通过 DNS、CDN 判断、真实 IP 推断和探活验证生成可读报告与资产关系图。

**当前项目仍处于 beta 阶段，接口、报告样式和策略流程还会继续调整。**

## 能做什么

- 多源资产采集：FOFA / Quake / zerozone / Hunter。
- 统一资产模型：域名、URL、IP、端口、标题、TLS、来源、可信度和原始字段归一。
- 去重与合并：按 `canonical_key` 合并同一资产，多源字段并集保留。
- 验证链路：DNS 解析、CDN / 云边缘识别、real_ip 候选、HTTP / 服务探活。
- 泛解析收敛：探活前剪明显合成噪音，探活后把通配 DNS 噪音收敛为簇。
- 域名与 IP 引用：域名展示 `real_ips`，IP 展示 `resolved_domains`。
- 报告输出：Markdown 报告、`asset_map.html` 资产图、`summary.json` 摘要。
- 可选学习：从采集结果沉淀策略特征，供下一轮策略生成使用。

## 工作流概览

```text
strategy / template
  -> collectors: FOFA / Quake / zerozone / Hunter
  -> normalizers: platform payload -> Asset
  -> merge: canonical_key 去重合并
  -> wildcard pre-prune: 探活前保守剪枝
  -> verification: DNS / cdncheck / real_ip / alive_probe
  -> wildcard collapse: 探活后泛解析噪音收敛
  -> report: Markdown + asset_map.html + summary.json
```

策略文件只描述测绘平台查询，不包含 `dns`、`real_ip`、`alive_probe` 任务。这些验证步骤由 collect workflow 统一执行。

## 安装与环境

建议使用项目本地虚拟环境：

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

环境检查：

```powershell
.venv\Scripts\python.exe main.py --check-env
```

常用外部 CLI：

- `dnsx`：批量 DNS 解析，缺失时回退 socket DNS。
- `cdncheck`：CDN / WAF / 云边缘识别，缺失时回退内置规则。
- ProjectDiscovery `httpx`：HTTP 探活，缺失时跳过对应探活能力。

凭证通过运行环境变量提供，项目不会读取 `.env`，也不会输出完整 secret。

## 配置

采集模式由 `apps/config/config.ini` 控制：

```ini
[collect_agent]
dev = true
```

- `dev = true`：dev 输出目录，流程与 full 共用。
- `dev = false`：full 输出目录。
- CLI 和 MCP 都不传 `mode`。

CLI 自动学习默认关闭：

```ini
[learning]
auto_learn = false
```

可选凭证：

- `FOFA_EMAIL` / `FOFA_KEY`
- `QUAKE_TOKEN`
- `ZEROZONE_KEY_ID`
- `QIANXIN_HUNTER_API_KEY`，兼容 `QAX_HUNTER_API_KEY` / `QIANXIN_HUNTER_KEY`

Hunter 专用代理在 `apps/config/config.ini` 的 `[proxy.hunter]` 配置，仅影响 Hunter collector。

## CLI 使用

单目标采集：

```powershell
.venv\Scripts\python.exe main.py --target example.com
.venv\Scripts\python.exe main.py --target example.com --target-type education
```

使用已生成策略：

```powershell
.venv\Scripts\python.exe main.py --target example.com --strategy output/strategy_agent/generated/example.com.iterated.json
```

查看采集摘要：

```powershell
.venv\Scripts\python.exe scripts\show_collect.py output/collect_agent/full_results/example.com_*.json
```

运行学习：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target example.edu --target-type education --collect output/collect_agent/full_results/example.json
```

只看学习提案、不写入：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target example.edu --target-type education --collect output/collect_agent/full_results/example.json --no-write
```

## MCP 使用

推荐的单目标顺序：

```text
1. collect-agent.check_env(refresh=false)
2. strategy-agent 生成并保存 query-only strategy，或校验用户提供的 strategy_path
3. collect-agent.run_collect(target, target_type 或 strategy_path)
4. collect-agent.read_collect_json(path)
5. collect-agent.read_collect_json(path, view="assets", offset=0, limit=50)
6. report-agent.validate_asset_classification / save_asset_classification（可选但推荐）
7. report-agent.generate_report(input_path=path, classification_path=可选)
8. report-agent.read_report(path=report_path)
```

不要用 `view="full"` 把大型 collect JSON 直接塞进上下文；资产明细用分页读取。

## 报告输出

`generate_report` 会生成：

- `report.md`：Markdown 报告。
- `asset_map.html`：单文件资产关系图，离线可打开。
- `summary.json`：报告摘要。

报告中的“已确认可达 / 待验证 / 低质量”是确定性可达性分层：

- 已确认可达：本轮 `alive_probe` 返回 `200/302/401` 且标题有意义。
- 待验证：测绘平台单源、WAF 拦截、已尝试但未成功确认的资产。
- 低质量：非 WAF 403/404、证书不匹配、明显错误页或噪声。

业务语义分类（如 VPN、SSO、OA、邮件、院系站群、第三方旁站）来自 `asset_classification` skill 或报告兜底逻辑，和可达性分层是两回事。

## 泛解析与真实资产保护

项目会处理通配 DNS 噪音，但默认保守：

- 探活前只剪明显合成主机名，例如长随机 hex、深嵌套、`_`、`acme-challenge`、`localhost`。
- 不会仅因为域名解析到通配 IP 就删除资产。
- 顶点通配（例如 `*.example.edu.cn`）只接受主动 DNS 探测确认。
- 探活后只塌缩状态等于 `catchall_status` 的噪声成员，WAF 403 或状态偏离的命名子域保留待验证。

## 开发验证

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

## 重要文档

- `README.md`：给人看的项目入口。
- `README_ROBOT.md`：给 AI / Agent 接手用的执行入口。
- `CLAUDE.md`：Claude / Codex 的长期执行手册。
- `HANDOFF.md`：当前分支的交接快照和最新事实源（便于Claude Code和Codex交接）。
- `docs/API.md`：四平台字段映射与统一派生契约。
- `docs/help.md`：外部工具安装与使用说明。
