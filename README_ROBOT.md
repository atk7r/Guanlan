# Guanlan Robot README

本文件给 AI / Agent / 自动化工具接手 Guanlan 仓库时使用。它不是给普通用户看的介绍页，而是“如何安全、准确、持续地维护这个项目”的执行说明。

优先级顺序：

1. 用户当前消息。
2. `CLAUDE.md` 的长期执行规则。
3. `HANDOFF.md` 的当前状态和公开交接摘要。
4. 本文件。
5. 代码和测试本身。

普通用户说明看 `README.md`；平台字段契约看 `docs/API.md`；外部工具安装看 `docs/help.md`。

## 1. 接手前必须做什么

每次开始任务前先完成下面检查：

```powershell
git status --short
git branch --show-current
git log -1 --oneline
```

然后按任务类型读文件：

- 改采集流程：先读 `agents/collect_agent/full/workflow_full.py`、`agents/collect_agent/asset_verification.py`。
- 改归一/去重：先读 `osint_ai/normalizers/base.py`、`merge.py`、`bridge.py` 和相关平台 normalizer。
- 改泛解析：先读 `osint_ai/normalizers/wildcard.py` 和 `tests/test_normalizers_wildcard.py`。
- 改报告：先读 `agents/report_agent/report_writer.py`、`markdown_renderer.py`、`asset_map_renderer.py`。
- 改 MCP：先读对应 `osint_mcp/*_server/tools.py` 和 `server.py`。
- 改策略：先读 `agents/strategy_agent/schemas.py`、`strategy_generator.py`、相关 skill。
- 改学习/记忆：先读 `agents/strategy_learning_agent/`、`agents/strategy_memory_agent/`。
- 改公开文档：同时检查 `README.md`、`README_ROBOT.md`、`CLAUDE.md`、`HANDOFF.md`。

不要凭文件名猜用途。先搜索引用：

```powershell
git grep -n "symbol_or_path"
```

如果 `rg` 或 `git grep` 不适合当前场景，用 PowerShell：

```powershell
Get-ChildItem -Recurse -File | Select-String -Pattern "symbol_or_path"
```

## 2. 绝对约束

- 全程中文沟通；命令、路径、代码标识、JSON 字段、英文专有名词可保留英文。
- 代码不直接调用 LLM。AI / skill 产物只能作为 JSON 参数传入，代码只做校验、规范化、兜底和渲染。
- 策略任务只允许 `fofa`、`quake`、`zerozone`、`hunter`。
- 禁止在 strategy task 中写 `dns`、`real_ip`、`alive_probe`。
- `dns`、`real_ip`、`alive_probe` 是 verify 阶段能力，不是 dispatcher task。
- 不改 `osint_mcp` 包路径；`.mcp.json` 按模块路径加载它。
- 不读 `.env`，不输出完整 secret，不保存 body 全文。
- 不提交 `.mcp.json`、`.env*`、`output/`、`.cache/`、`.venv/`、真实目标列表、本地运行产物、个人机器路径。
- 输出路径必须锚定项目根，不依赖当前工作目录。
- 测试使用标准库 `unittest`，不要随意新增依赖。
- 不要把“已探测过”写成“已确认可达”。
- “已确认可达”只能来自本轮 `alive_probe`，且状态码和标题满足规则。
- 删除文件、移动目录、改包名之前必须先查引用。
- 不要为了修报告表象而绕过采集/验证层根因。

## 3. 项目边界

Guanlan 的基本分层：

```text
strategy_agent
  -> 生成 query-only strategy
  -> 不执行采集
  -> 不读取凭证

collect_agent
  -> 四平台采集
  -> 平台 payload 归一为 Asset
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
  -> 采集后独立学习
  -> 不在 run_collect 内等待
```

稳定原则：

- strategy 只决定“去哪些平台查什么 query”。
- collect 负责“把候选资产变成可验证资产”。
- report 负责“消费 collect JSON 并解释给人看”。
- learning / memory 是后置优化，不是采集主链路的一部分。

## 4. 关键文件地图

入口：

- `main.py`：项目根 CLI 入口。
- `apps/cli/main.py`：CLI 编排。
- `apps/config/config.ini`：采集模式、学习开关、Hunter 代理开关。
- `mcp.example.json`：MCP 配置示例，真实 `.mcp.json` 不提交。

采集：

- `agents/collect_agent/full/workflow_full.py`：full/dev 共用主管线。
- `agents/collect_agent/dev/workflow_dev.py`：dev 委托入口。
- `agents/collect_agent/asset_verification.py`：DNS / CDN / real_ip / alive_probe 验证编排。
- `agents/collect_agent/config_loader.py`：配置读取，尤其 Hunter 代理配置。
- `osint_ai/dispatcher.py`：四平台 task dispatch。
- `osint_ai/worker_pool.py`：collector worker 与错误建议。

Collector：

- `osint_ai/collectors/fofa.py`
- `osint_ai/collectors/quake.py`
- `osint_ai/collectors/zerozone.py`
- `osint_ai/collectors/hunter.py`
- `osint_ai/collectors/dnsx.py`
- `osint_ai/collectors/cdncheck.py`
- `osint_ai/collectors/real_ip.py`
- `osint_ai/collectors/httpx_probe.py`
- `osint_ai/collectors/service_probe.py`

归一和报告消费：

- `osint_ai/normalizers/base.py`：Asset 模型、host 抽取、canonical key、字段截断。
- `osint_ai/normalizers/{fofa,quake,zerozone,hunter}.py`：平台记录派生。
- `osint_ai/normalizers/merge.py`：多源合并。
- `osint_ai/normalizers/bridge.py`：legacy collect JSON 到 Asset。
- `osint_ai/normalizers/cluster.py`：同源簇。
- `osint_ai/normalizers/wildcard.py`：泛解析剪枝与塌缩。

报告：

- `agents/report_agent/report_writer.py`：Markdown 报告主体。
- `agents/report_agent/markdown_renderer.py`：Markdown 渲染入口。
- `agents/report_agent/asset_map_renderer.py`：资产图数据映射。
- `asset-mapping-viz/assets/template.html`：资产图 HTML 模板。
- `agents/report_agent/skills/asset_classification/`：AI 资产语义分类 skill。

MCP：

- `osint_mcp/collect_server/tools.py`
- `osint_mcp/report_server/tools.py`
- `osint_mcp/strategy_server/tools.py`
- `osint_mcp/learning_server/tools.py`
- `osint_mcp/memory_server/tools.py`

测试：

- `tests/test_full_workflow_phases.py`
- `tests/test_asset_verification_enrich.py`
- `tests/test_normalizers_*.py`
- `tests/test_report_writer.py`
- `tests/test_asset_map_renderer.py`
- `tests/test_collect_server_tools.py`

## 5. 标准 MCP 主循环

单目标自主运营推荐流程：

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

执行细节：

- 第 1 步失败就停，不继续采集。
- 第 2 步策略生成失败时，才退静态模板。
- 第 3 步失败就停，不手工拼非法 task。
- 第 4 步成功后，只使用返回的 collect JSON 路径。
- 第 5 步默认读 summary。
- 第 6 步读资产必须分页，不要直接读完整 JSON。
- 第 7 步分类输入只能使用 compact asset summary。
- 第 10 步 report agent 只接收路径，不接收完整 collect JSON 正文。
- learning / memory 不塞进 run_collect。

禁止事项：

- 不要默认读取 `view="full"`。
- 不要把完整 `assets`、body、headers、cookies、tokens 放进 AI 上下文。
- 不要猜测输出路径。
- 不要把 report 阶段的兜底分类写回 collect JSON。
- 不要把 AI 语义分类当作可达性事实。

## 6. CLI 使用口径

环境检查：

```powershell
.venv\Scripts\python.exe main.py --check-env
```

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

读取摘要：

```powershell
.venv\Scripts\python.exe scripts\show_collect.py <collect_json_path>
```

学习：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target example.edu --target-type education --collect <collect_json_path>
```

dry-run 学习：

```powershell
.venv\Scripts\python.exe scripts\run_learning.py --target example.edu --target-type education --collect <collect_json_path> --no-write
```

## 7. 策略生成规则

允许 collector：

```text
fofa
quake
zerozone
hunter
```

禁止 collector：

```text
dns
real_ip
alive_probe
httpx
cdncheck
service_probe
```

策略必须是 query-only：

```json
{
  "collector": "fofa",
  "query": "domain=\"example.com\"",
  "size": 100,
  "priority": "high"
}
```

平台策略：

- FOFA / Quake 是基础并行测绘源。
- zerozone 依赖 `ZEROZONE_KEY_ID`，适合组织关联 / 攻击面线索。
- Hunter 依赖奇安信鹰图 key，作为国内补充测绘源。
- 没有对应 key 时，不要生成注定跳过的大量任务，除非用户明确要求验证降级行为。

安全规则：

- strategy skill 不执行 collector。
- strategy skill 不读取本地环境变量。
- strategy skill 不输出 secret、cookie、headers、token、命令、payload、POC。
- validator 报错时修策略，不绕过 validator。

## 8. 采集与验证顺序

实际顺序：

```text
query_tasks_only()
  -> dispatch_query_tasks()
  -> normalize_legacy_assets()
  -> merge_normalized_assets()
  -> _roots_from_tasks()
  -> prune_wildcard_noise()
  -> [:max_assets]
  -> verify_assets_sync/async()
      -> dnsx / socket DNS
      -> cdncheck / fallback CDN rules
      -> real_ip
      -> alive_probe
      -> _link_domain_ips()
  -> clean_assets()
  -> collapse_wildcards()
  -> write collect JSON
```

重要字段：

- `asset`：资产值。
- `asset_type`：`domain` / `url` / `ip` 等。
- `canonical_key`：去重合并主键。
- `source` / `sources` / `merged_sources`：来源。
- `metadata.reachability`：可达性分层依据。
- `metadata.alive_probe_attempted`：只表示尝试过探活。
- `metadata.real_ips`：域名关联真实 IP。
- `metadata.resolved_domains`：IP 关联域名。
- `metadata.probable_cdn`：CDN / WAF / Cloud 边缘信号。
- `tags`：WAF、cdn、泛解析、噪音资产、待验证等标签。

合并规则：

- 集合字段并集保留。
- 标量字段冲突时保留代表值，并把冲突写入 `field_conflicts`。
- `real_ips` / `resolved_domains` 必须按集合并集保留。
- IP 不并入域名；域名不吞 IP。

## 9. 泛解析规则

这是高风险逻辑，宁可少剪，不能误删真实服务。

探活前：

- 没有 HTTP 状态，不能按“解析到通配 IP”剪。
- 只能剪明显合成主机名。
- 明显合成包括：长随机 hex、深嵌套、`_`、`acme-challenge`、`me-challenge`、含 `localhost`。
- 普通业务名不剪，例如 `cas`、`oa`、`admin`、`vpn`、`mail`、`jw`、`data-screen`。
- `resolve_fn=None` 时不收顶点通配。

探活后：

- 先确认 wildcard zone。
- 顶点通配只接受主动 DNS 探测确认。
- 只塌缩 `_is_noise` 且状态等于 `catchall_status` 的成员。
- WAF 403、状态偏离 catchall 的命名子域保留待验证。
- 真实 root 资产保留并打“泛解析”标签，不生成重复代表。
- 已塌缩成员从存活 IP 的 `resolved_domains` 中移除。

多根域：

- 从策略 query 中抽 `domain="..."` / `domain:"..."`。
- 与主 target 合并去重。
- 每个 root 独立判断顶点通配。

必须覆盖的测试场景：

- 顶点通配 + 真 root + 真子域。
- WAF 403 保护。
- 多根域互不干扰。
- NXDOMAIN 不塌缩。
- 无 dnsx 不收顶点。
- pre_pruned + collapse 计数合并。

## 10. 可达性和报告规则

确定性分层：

- 已确认可达：本轮 `alive_probe`，状态码 `200/302/401`，标题有意义。
- 待验证：平台单源、WAF 拦截、已尝试但未确认。
- 低质量：非 WAF 403/404、证书 SAN 不匹配、明显错误页、噪声。

解释规则：

- `alive_probe_attempted=true` 不等于 confirmed。
- FOFA / Quake / zerozone / Hunter 命中不等于 confirmed。
- WAF 403 不直接当低质量。
- 高价值入口只从 confirmed 中筛选。
- AI 业务分类不能覆盖确定性分层。

报告产物：

- `report.md`
- `asset_map.html`
- `summary.json`
- 可选 `classification.json`

报告路径：

```text
output/report_agent/<target>/
```

报告展示：

- 域名可展示 `真实IP: ...`。
- IP 可展示 `归属: ...`。
- 高价值 VPN / SSO / 邮件等资产应带出关联真实 IP。
- asset_map 节点可带 `realIps` / `resolvedDomains`。

## 11. AI 资产语义分类规则

输入只能是 compact asset summary：

```json
{
  "asset": "",
  "asset_type": "",
  "title": "",
  "tags": [],
  "source": "",
  "confidence": 0.0,
  "tls": {},
  "status": "",
  "resolved_domains": [],
  "real_ips": []
}
```

禁止输入：

- response body 全文。
- request / response headers。
- cookie。
- token。
- secret。
- API key。
- 本地环境变量。
- exploit / payload / POC。

分类输出必须：

- 经 `report-agent.validate_asset_classification`。
- 再由 `report-agent.save_asset_classification` 保存。
- 最后传给 `generate_report(..., classification_path=...)`。

IP 归属提示：

- `resolved_domains` 含目标根域或其子域，可辅助判断 core。
- `resolved_domains` 为空或全是非目标域，通常 third_party / unrelated。
- `probable_cdn` 或 CDN/WAF tag 命中时，云边缘 IP 不默认归本单位。

## 12. 敏感信息和公开发布规则

绝不提交：

- `.env`
- `.env.*`
- `.mcp.json`
- `.venv/`
- `.cache/`
- `output/`
- `dist/`
- `.idea/`
- `__pycache__/`
- 真实目标列表。
- 真实采集结果。
- 真实 token / key / cookie / password。
- 本机绝对路径。
- 用户名、代理地址、代理账号、代理密码。

公开上传前必须检查：

```powershell
python scripts/security_check.py
git status --short
git ls-files
```

常见密钥形态扫描：

```powershell
Select-String -Path (Get-ChildItem -Recurse -File | Select-Object -ExpandProperty FullName) `
  -Pattern 'gho_[A-Za-z0-9_]+|sk-[A-Za-z0-9_-]+|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |OPENSSH |EC |)PRIVATE KEY-----'
```

如果要发布公开仓库，推荐生成干净发布目录并重新初始化 Git 历史，而不是推送本地工作仓库历史。

公开版 `CLAUDE.md` / `HANDOFF.md` 必须脱敏：

- 不含真实目标。
- 不含本机路径。
- 不含本地分支和提交线。
- 不含真实运行产物路径。
- 不含凭证配置状态。
- 不含个人机器用户名。

## 13. 测试策略

最小验证：

```powershell
python -m unittest discover -s tests -p "test_*.py"
python -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

如果有 `.venv`：

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

按改动范围加测：

- 改 normalizer：跑 `tests/test_normalizers_*.py`。
- 改 wildcard：跑 `tests/test_normalizers_wildcard.py`。
- 改 verify：跑 `tests/test_asset_verification_*.py`、`tests/test_cdncheck.py`、`tests/test_dnsx.py`、`tests/test_real_ip.py`。
- 改 report：跑 `tests/test_report_writer.py`、`tests/test_asset_map_renderer.py`。
- 改 MCP tools：跑 `tests/test_collect_server_tools.py` 和对应 server tests。
- 改 strategy：跑 `tests/test_strategy_generator.py`、`tests/test_strategy_library.py`、`tests/test_query_builder.py`。

测试失败处理：

- 先读失败断言，不要盲目改测试。
- 如果测试覆盖废弃能力，更新测试，不回退 schema。
- 如果行为确实变了，同步 README / CLAUDE / HANDOFF / docs。
- 不要把警告当失败；但要确认 warning 是否为预期降级。

## 14. 代码修改纪律

改动前：

- 查引用。
- 看相邻代码风格。
- 找现有 helper。
- 找对应测试。
- 明确输入/输出契约。

改动中：

- 优先复用已有 helper。
- 不新增无必要抽象。
- 不扩大行为边界。
- 不修改无关文件。
- 不把本地运行产物写进源码目录。

改动后：

- 跑相关测试。
- 跑全量 unittest 和 compileall。
- 更新必要文档。
- `git diff --check`。
- 最终说明改了什么、验证了什么、是否提交/推送。

删除文件前：

```powershell
git grep -n "path_or_symbol"
```

移动文档前：

- 查所有引用。
- 更新 README / HANDOFF / CLAUDE / docs。
- 再跑搜索确认没有旧路径残留。

## 15. 常见任务怎么做

### 15.1 改 collector

1. 读对应 `osint_ai/collectors/<name>.py`。
2. 检查凭证读取是否只来自环境变量。
3. 确认日志和异常不输出 secret。
4. 更新 normalizer 或 source record 截断规则。
5. 加 collector 测试。
6. 跑对应测试和全量验证。

### 15.2 改 normalizer

1. 先看 `docs/API.md` 字段契约。
2. 修改平台 normalizer。
3. 确认 `build_normalized_asset` 输入字段。
4. 确认 `metadata` 与 `raw.sources_raw` 不爆体积。
5. 更新 merge / bridge 测试。

### 15.3 改 verify

1. 不改变 `verify_assets_sync/async` 返回签名，除非用户明确要求。
2. 保持 DNS / cdncheck / real_ip / alive_probe 分层。
3. IP 资产仍独立。
4. CDN 缺失必须降级，不应误归 core。
5. 更新验证 summary 和测试。

### 15.4 改 report

1. 不改变 collect JSON 源事实。
2. 可达性分层走确定性逻辑。
3. AI 分类只影响业务语义，不覆盖 confirmed/pending/low。
4. Markdown 和 asset_map 字段要同步。
5. 旧报告 HTML 不是证据，必须重新生成后验证。

### 15.5 改 MCP

1. 不改包路径。
2. 工具输入输出必须小而明确。
3. 大 JSON 用分页。
4. 路径必须来自工具返回值。
5. 工具描述同步更新。

### 15.6 改公开文档

1. `README.md` 只写人怎么用。
2. `README_ROBOT.md` 写 AI 怎么接手。
3. `CLAUDE.md` 写长期执行约束。
4. `HANDOFF.md` 写当前公开状态。
5. 不写真实目标、私有路径、凭证状态、本地输出路径。

## 16. 发布到公开 Guanlan 仓库

公开仓库地址：

```text
https://github.com/atk7r/Guanlan
```

推荐发布方式：

1. 从当前工作树复制允许公开的 tracked 文件到临时发布目录。
2. 用脱敏版 `CLAUDE.md` / `HANDOFF.md` 覆盖。
3. 扫描敏感文件名和密钥形态。
4. 在发布目录 `git init -b main`。
5. `git add . && git commit`。
6. `git push --force origin main`。
7. fetch 远端后复查文件树。
8. 删除临时发布目录。

强推公开仓库前必须确认：

- 远端历史可以被替换。
- 发布目录不是原始工作仓库。
- 发布目录没有 `.git` 历史。
- 发布目录没有被忽略的本地文件。
- 发布目录的 README 是用户认可版本。

## 17. 最终回复模板

完成任务后，最终回复应包含：

- 改了哪些文件。
- 是否更新文档。
- 跑了哪些验证。
- 是否提交。
- 是否推送。
- 远端提交 hash。
- 工作区是否干净。

不要长篇复述内部实现；只给用户需要确认的结果。
