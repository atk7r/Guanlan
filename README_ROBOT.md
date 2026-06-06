# Guanlan Robot README

本文件给 AI / Agent / 自动化接手 Guanlan 仓库时使用。人类介绍看 `README.md`；当前事实快照先看 `HANDOFF.md`；长期执行规则以 `CLAUDE.md` 为准。用户的最新指令优先级最高。

## 接手顺序

1. 读 `HANDOFF.md`，确认当前分支、最新提交、已完成项、待办和测试基线。
2. 读 `CLAUDE.md` 的必守约束、MCP 流程、报告分类规则。
3. 只在需要字段契约时读 `docs/API.md`，只在需要外部工具安装时读 `docs/help.md`。
4. 做代码改动前先用搜索定位引用，避免改包路径或删除仍被 MCP / CLI 使用的模块。
5. 改完跑验证，更新必要文档，再提交或等待用户要求提交。

## 绝对约束

- 全程中文沟通，命令、路径、代码标识和 JSON 字段可保留英文。
- 代码不直接调用 LLM。AI / skill 产物只能作为 JSON 参数传入，代码负责校验、规范化、兜底和渲染。
- 策略只允许 `fofa`、`quake`、`zerozone`、`hunter` query。禁止在 strategy task 中写 `dns`、`real_ip`、`alive_probe`。
- 不改 `osint_mcp` 包路径；`.mcp.json` 按模块路径加载它。
- 不读 `.env`，不输出完整 secret，不保存 body 全文。
- 输出路径必须锚定项目根，不依赖当前工作目录。
- 测试使用标准库 `unittest`，不要随意新增依赖。
- 不要把“已探测过”写成“已确认可达”。确认可达只能来自本轮 `alive_probe`，且状态码 / 标题满足规则。

## 当前架构边界

```text
strategy_agent
  -> 生成 query-only strategy

collect_agent
  -> 四平台采集
  -> normalizer 归一为 Asset
  -> canonical_key 合并
  -> 泛解析探活前剪枝
  -> DNS / cdncheck / real_ip / alive_probe 验证
  -> 泛解析探活后塌缩
  -> 写 collect JSON

report_agent
  -> 可选 AI 资产语义分类
  -> Markdown report
  -> asset_map.html
  -> summary.json

strategy_learning_agent / strategy_memory_agent
  -> 采集后独立学习，不在 run_collect 内等待
```

## 关键文件

- `main.py`：CLI 入口。
- `apps/config/config.ini`：采集模式、学习开关、Hunter 代理。
- `agents/collect_agent/full/workflow_full.py`：full/dev 共用采集管线。
- `agents/collect_agent/dev/workflow_dev.py`：dev 委托入口。
- `agents/collect_agent/asset_verification.py`：DNS / CDN / real_ip / alive_probe 验证编排。
- `osint_ai/normalizers/base.py`：统一 Asset 模型与 canonical key。
- `osint_ai/normalizers/{fofa,quake,zerozone,hunter}.py`：平台 payload 派生。
- `osint_ai/normalizers/merge.py`：多源合并。
- `osint_ai/normalizers/bridge.py`：legacy payload 到 Asset 的桥接。
- `osint_ai/normalizers/wildcard.py`：泛解析探活前剪枝与探活后塌缩。
- `agents/report_agent/report_writer.py`：Markdown 报告。
- `agents/report_agent/asset_map_renderer.py`：资产图数据映射。
- `asset-mapping-viz/assets/template.html`：资产图 HTML 模板。
- `osint_mcp/collect_server/tools.py`：collect MCP 工具。

## 标准 MCP 主循环

单目标自主运营：

```text
1. collect-agent.check_env(refresh=false)
2. strategy-agent 生成 query-only strategy
3. collect-agent.validate_strategy(strategy_path)
4. collect-agent.run_collect(target, strategy_path)
5. collect-agent.read_collect_json(path)
6. collect-agent.read_collect_json(path, view="assets", offset=0, limit=50)
7. asset_classification skill 生成分类 JSON
8. report-agent.validate_asset_classification
9. report-agent.save_asset_classification
10. report-agent.generate_report(input_path=path, classification_path=classification_path)
11. report-agent.read_report(path=report_path)
12. 如用户要求，再单独跑 learning / memory
```

禁止事项：

- 不要默认读取 `view="full"`。
- 不要把完整 collect JSON、body、headers、cookies、tokens 放进 AI 上下文。
- `run_collect` 成功后只使用它返回的路径，不猜 CWD 相对路径。
- `check_env` 失败时停止，不继续采集。
- 没有用户明确要求时，不把 learning 塞进 collect 流程。

## 采集与验证口径

采集源：

- FOFA / Quake 是基础并行测绘源。
- 0.zone 仅在 `ZEROZONE_KEY_ID` 存在时使用。
- Hunter 优先用 `QIANXIN_HUNTER_API_KEY`，兼容 `QAX_HUNTER_API_KEY` / `QIANXIN_HUNTER_KEY`。

验证顺序：

```text
normalize + merge
  -> prune_wildcard_noise()
  -> [:max_assets]
  -> verify_assets_sync/async()
      -> dnsx / socket DNS
      -> cdncheck / fallback CDN rules
      -> real_ip
      -> alive_probe: httpx_probe or service_probe
      -> _link_domain_ips()
  -> normalize_legacy_assets()
  -> collapse_wildcards()
```

域名与 IP：

- 域名资产可带 `metadata.real_ips`。
- IP 资产可带 `metadata.resolved_domains`。
- IP 始终独立资产，不并入域名，不改 canonical key。
- 报告归属判断优先看 `resolved_domains` 和 `probable_cdn`：云上 / 无关联 IP 不默认归本单位。

## 泛解析安全规则

这是高风险逻辑，必须保守。

- 探活前没有 HTTP 状态，不能按“解析到通配 IP”删除资产。
- 探活前只剪明显合成主机名：长随机 hex、深嵌套、`_`、`acme-challenge`、`me-challenge`、含 `localhost`。
- `cas`、`oa`、`admin-platform`、`data-screen`、`jw` 等普通服务名不算合成名。
- 顶点通配候选，如 `*.a.edu.cn`，只接受主动 DNS 探测确认；`resolve_fn=None` 时不收顶点。
- 多根域来自策略 query 中的 `domain="..."` / `domain:"..."`，与主 target 合并去重。
- 探活后只塌缩 `_is_noise` 且状态等于 `catchall_status` 的成员。
- WAF 403、状态偏离 catchall 的命名子域、真实 root 资产必须保留待验证。
- 已塌缩成员要从存活 IP 的 `resolved_domains` 中剔除。

## 报告分类口径

确定性可达性分层：

- `confirmed`：本轮 `alive_probe` 来源，状态码 `200/302/401`，标题有意义。
- `pending`：平台单源、WAF 拦截、已尝试但未成功确认。
- `low_quality`：非 WAF 403/404、证书 SAN 不匹配、明显错误页或噪声。

业务语义分类：

- 来自 `agents/report_agent/skills/asset_classification`。
- 输入资产摘要应包含 `asset`、`asset_type`、`title`、`tags`、`source`、`confidence`、`tls`、`status`、`resolved_domains`、`real_ips`。
- 分类输出必须经 `report-agent.validate_asset_classification`。
- 高价值入口只从已确认可达资产里筛。

## 修改代码前检查

常用搜索：

```powershell
git status --short
git grep -n "symbol_or_path"
```

如果 `rg.exe` 在 Windows 上报 `Access is denied`，用 PowerShell：

```powershell
Get-ChildItem -Recurse -File | Select-String -Pattern "symbol_or_path"
```

删除或移动文件前：

1. `git grep -n "<path-or-symbol>"` 确认引用。
2. 检查 `.mcp.json`、`CLAUDE.md`、`HANDOFF.md`、`README*.md`、`docs/*.md`。
3. 每一步后跑测试或至少跑相关测试。

## 验证命令

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

如果本地没有 `.venv`，可临时用：

```powershell
python -m unittest discover -s tests -p "test_*.py"
python -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

## 文档同步规则

- 行为变化：更新 `CLAUDE.md` 或 `HANDOFF.md`。
- 用户入口变化：更新 `README.md`。
- AI 接手流程或约束变化：更新 `README_ROBOT.md`。
- 平台字段契约变化：更新 `docs/API.md`。
- 外部 CLI / 安装变化：更新 `docs/help.md`。

完成后在最终回复中说明：

- 改了哪些文件。
- 跑了哪些验证。
- 是否提交，提交 hash 是什么。
