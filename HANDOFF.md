# 当前交接快照

> 单一事实源。接手时先读这一份，不要重新扫描全项目。完成工作后只更新“状态 / 最近完成 / 动态默认源策略 / 待办 / 核心约束”，保持一屏内能读完。

## 状态

- 日期：2026-06-12
- 当前分支：`codex/guanlan-beta`
- 最新提交：见 `git log -1`
- 本轮提交线（均已 commit 本分支，未推远端）：见 `git log --oneline`
- 当前基线：411 个单元测试通过（2026-06-12 本地验证）；`compileall` 通过
- config 状态：`apps/config/config.ini` `dev = false`（full 模式）
- 文档状态：`CLAUDE.md`、本文件已同步本轮改动

## 架构方向

- 项目目标是“由智能体自主运营的信息收集系统”。
- 运行时的大语言模型就是智能体本身，例如 Claude Code / Agent SDK；代码内部不直接调用大语言模型接口。
- 代码保持确定性，只负责校验、规范化、兜底、采集、验证、学习和报告。
- 智能体和技能产物只作为 JSON 参数传入代码；采集凭证留在运行环境中，智能体不读取、不输出、不保存密钥。

## 最新完成（2026-06-12，VPN折叠/org-scope + 测活回填 + AI 可达性研判 + reverify + 取消高低价值）

- **VPN 隧道折叠**：`osint_ai/normalizers/vpn_fold.py` 把同 vpn 后缀 + 同网关 IP 的反代隧道子域折叠成「网关 + N 条隧道」；占比只在已解析成员内算（避免未解析 url 形态稀释），未解析隧道随网关折叠、异 IP 真实资产保留。
- **测活过程元数据回填修复**：`bridge._backfill_reachability` 新增 `_verify_process_index`，把 `_mark_attempted` 写的 `alive_probe_attempted/reachable/targets/unreachable_reason/cdn_bypass` 随可达性结论按 canonical_key 回填（平台 record 重建会丢，导致 tools 计数/MCP 视图/report 原因/learner 计数静默失效）。
- **CDN 绕过结局**：`cdn_bypass()` 返回 `(origins, outcomes)`，绕过失败也记 `result=no_match/no_candidates` 戳到 fronted 域名（历史 DNS 源未接时恒 no_candidates）。
- **AI 正交可达性研判**：`asset_classification` 输出可选 `reachability_verdict ∈ likely_real/likely_noise/needs_human`（只对 pending/low，不改「已确认可达」）；报告「原因」列优先显示研判 + 理由，`needs_human` 单列「待人工终裁」；verdict/类目按 `_asset_hostport` 跨 url/host 形态匹配。
- **reverify_hosts 工具**：`agents/collect_agent/reverify.py` + collect-agent MCP，对 needs_human/未探测 host 补一次确定性探测、回填可达性写 `*_reverified.json`，补探 200/302/401+标题可合法升 confirmed；闭环＝采集→分类→reverify→重报告→残留落人工（CLAUDE.md §2.0 第 6.5 步）。
- **取消高/低价值划分**：报告删「高价值入口」节、asset_map 删「高价值清单」/⭐、`is_high_value` 从 skill/校验器/兜底移除、show_collect 删 high_value、asset-mapping-viz（template/data/references/SKILL）status 收敛为 ok/risk/noise。保留学习层内部 `_is_high_value` 查询有效性指标。资产按业务类目 + 归属平铺，价值由人工判断。

## 最新完成（2026-06-07，泛解析收敛 + 域名↔IP 引用 + dev=full + AI 分类补字段）

- **探活可达口径统一**：`is_meaningful_title`（`text_utils`）—— 错误页标题（403/404 及 5xx 网关/服务错误）不算有意义；`bridge._reachability`、`report._asset_layer`、`asset_verification._merge_probe_evidence` 三处同口径，修「200 但页面是错误页」误判已确认可达 + 标签打架。
- **merge 多源冲突标量化**：`merge.py` 冲突字段写单一代表标量 + `field_conflicts` 另存，消除 `{值:[源]}` dict 泄漏到 title/status_code。
- **泛解析（通配 DNS）收敛** `osint_ai/normalizers/wildcard.py`：探活前 `prune_wildcard_noise`（仅剪明显合成名：hex/深嵌套/_/acme/localhost，省 alive_probe + 保 max_assets 名额）+ 探活后 `collapse_wildcards`（噪音收敛成后缀 apex 代表 + 顶层 `wildcard_clusters`，保真实服务），并清理存活 IP `resolved_domains` 里的噪音残留。2026-06-07 追加修复：支持 `roots` 多根域和根域顶点通配（如 `*.a.edu.cn` / `*.a.cn`）；顶点候选只接受 dnsx 主动确认；塌缩只收「噪音且状态等于 catchall_status」的成员，WAF 403/状态偏离的命名子域保留待验证；真实 root 资产保留并打「泛解析」标，不生成重复代表。报告加「泛解析簇」小节。
- **域名↔IP 双向引用（B1）**：`asset_verification._link_domain_ips` 给域名挂 `real_ips`、IP 挂 `resolved_domains`（IP 仍独立资产，跳过 IP 自引用）；`bridge._derived_from_legacy` 透传 + `merge.SET_FIELDS` 并集保留，两次归一不丢；报告 Markdown「关联」列 + asset_map「真实IP/归属」展示。
- **IP 归属兜底修正（B2）**：`report_writer._fallback_category` 用 `resolved_domains`/`probable_cdn` 判 IP 归属（含目标根域→core，云上/无关联→third_party），不再把云上 IP 默认归本校。
- **AI 分类输入补字段**：`read_collect_json` 摘要视图 `_compact_asset` 暴露 `resolved_domains`/`real_ips`，`asset_classification` skill schema + guidance 接收，AI 归属与兜底同源。
- **dev = full 管线**：抽 `workflow_full.run_collect_pipeline(mode)` 为 full/dev 共用；`run_dev_workflow` 仅委托 `mode="dev"`（输出 `dev_results/`、`mode=dev`、路径键 `dev_result`），report 由 CLI 层按 mode 门控（dev 不出报告）。删 dev 旧 benchmark（`select_dev_queries`/`query_benchmark`/`dev_runner`）。
- IP 免解析：`_ip_dns_carrier` 让 real_ip 对 IP 输入跳过 PTR 反查。
- 实测 lygtc.edu.cn（dev/full 均验证）：剪枝~52 + 塌缩~81 → 1 簇 `pass.lygtc.edu.cn`；低质量 142→8~13；真实服务零误伤（confirmed 不变）；IP 归属准（邮件 IP 解析自 imap/pop/smtp）。

## 本批完成（合规范+去重+聚类+report 消费）

**T1–T6 数据层：合规范 + 去重**
- `osint_ai/normalizers/base.py` — 抽 host / 归一 80·443 端口 / 算 canonical_key / products 归一 / 大文本截断 / 组装统一 Asset（派生层进 metadata、原始全字段进 `raw.sources_raw[source][]`）
- `quake.py` / `fofa.py` / `hunter.py` / `zerozone.py` — 四平台 per-platform normalizer（按 `docs/API.md` 派生映射）
- `merge.py` — 按 canonical_key 合并：集合并集、标量「相同去重/不同保留(+conflicts)」、sources 并集
- `bridge.py` — 影子接入：dispatch 后资产经 normalizer + merge 产出 `normalized_assets` + 探活回填 `reachability` 进 collect JSON；report 入口 `assets_for_report(payload)` 实时重算规范化
- `docs/API.md` — 四平台真实 payload 字段树 + 30 字段统一派生契约 + 去重键/字段合并规则
- 4 个 collector 解析时存截断后的 `source_record`（`truncate_record` 防 JSON 爆炸）
- 测试：`test_normalizers_{base,quake,fofa,hunter,zerozone,merge,bridge}.py`（~45 项）

**T7–T8 接入与验证**
- `workflow_dev` / `workflow_full` 当前流程：四平台采集 → per-platform normalizer 合规化 → `canonical_key` 合并 → `max_assets` 按唯一资产截断 → DNS / real_ip / alive_probe 分流验证 → 重算 `reachability` → 写 `assets` / `normalized_assets` / `asset_clusters`
- dev 采集参数对齐 full：max_assets=200 / http_timeout=5 / enable_favicon=true
- 4 个真实采集健壮性修复（dev 单资产异常兜底 / alive_probe 捕获 RemoteDisconnected / httpx 子进程 UTF-8 解码 / last_seen 不当冲突）
- 实测 jssvc.edu.cn：81 资产 → 58 normalized，多源合并 18，conflicts 7

**同源簇 + report 消费（ARL 式资产架构）**
- `osint_ai/normalizers/cluster.py` — 多键并查集聚类（cname-eTLD+1 / favicon / C段）+ 簇性质判定（自建 vs 第三方托管，provider=外部注册域）
- `report_writer._cluster_section` — report.md 加 §6 同源关联簇章节
- `asset_map_renderer` — asset_map.html 加同源簇拓扑区块（CSS+DOM+renderClusters JS）
- `markdown_renderer` / `asset_map_renderer` 入口切到 `assets_for_report`（实时重算规范化，去重+全字段+可达性）
- `_asset_layer` 优先用 `reachability` 字段（与 bridge 一致）

**后置探活 + 分流（前期，已合并进本分支）**
- `httpx_probe.py` / `service_probe.py` / `cdn_bypass.py`
- `asset_verification.py` 重写探活分流 + CDN 三态 + cdn_type 回填

## 当前采集流程（已修复）

```text
strategy tasks
  -> query_tasks_only()
  -> 四平台采集：FOFA / Quake / zerozone / Hunter
  -> per-platform normalizer 合规化为统一 Asset
  -> merge_normalized_assets() 按 canonical_key 合并
  -> _roots_from_tasks() 从 query 的 domain="..." / domain:"..." 抽取目标根域集合
  -> prune_wildcard_noise() 探活前剪明显合成的通配噪音子域（dnsx 主动确认；支持多根域/顶点通配；省探活+保名额）
  -> [:max_assets] 按唯一 canonical_key 截断
  -> verify_assets_sync/async()
      -> dnsx 批量解析 host 的 A/CNAME（缺失回退 socket dns_lookup）
      -> cdncheck 批量判 CDN（缺失回退手写 is_probable_cdn）
      -> real_ip 计算候选 IP + 回填 dns 资产 cdn tag
      -> alive_probe 分流：web/http(s) 走 httpx_probe；非 web 端口走 service_probe
      -> alive_probe 证据回填原资产（同主机重定向去重）
      -> _link_domain_ips() 域名挂 real_ips / IP 挂 resolved_domains（双向引用，IP 仍独立）
         注：cdn_bypass 仍在调用链，但依赖历史 DNS、当前架构下恒空（待办 D 级）
  -> normalize_legacy_assets() 重算最终 reachability（幂等，保留 WAF/cdn tag）
  -> collapse_wildcards() 探活后塌缩通配噪音为代表 + wildcard_clusters，顶点通配仅主动确认；状态偏离 catchall 的 WAF/命名子域保留；清 IP resolved_domains 噪音
  -> 写 collect JSON: assets / normalized_assets / asset_clusters / wildcard_clusters / verification_summary
```

full 与 dev 共用 `run_collect_pipeline(mode)`（仅输出目录/`mode`/路径键不同，dev 不出报告）。落点：`agents/collect_agent/full/workflow_full.py`、`agents/collect_agent/dev/workflow_dev.py`、`osint_ai/normalizers/{bridge,wildcard,merge}.py`、`agents/collect_agent/asset_verification.py`。验证：`python -m unittest discover -s tests -p "test_*.py"`，358 项通过。

## 最新完成（2026-06-06，dnsx 批量 DNS 替代 socket）

- 新增 `osint_ai/collectors/dnsx.py`：封装 ProjectDiscovery `dnsx` CLI，`DNSX_PATH` 优先；`resolve_dns(hosts)` 批量解析返回 `{host: {a, cname}}`，缺失/失败返回 `None`、空输入 `{}`，调用方据此回退 socket。
- `dns.py` 重构：抽出 `_assemble_dns_assets`（socket / dnsx 两路共用资产组装）；新增 `dns_lookup_batch(hosts)` —— dnsx 可用时一次批量解析（可靠 CNAME），否则并发 socket `dns_lookup` 回退，保持原性能与输出结构；`dns_lookup`（单 host socket）保留。
- `asset_verification.py`：`_resolve_host`（逐 host 并发）改为 `_resolve_hosts`（批量调 `dns_lookup_batch`）；verify sync/async 入口改批量；删 unused `ThreadPoolExecutor`。**verify 前段现为两次批量子进程：dnsx 解析 → cdncheck 判 CDN → real_ip**。
- 价值：socket `gethostbyname_ex` 的 CNAME（aliases）很多系统拿不到真 CNAME 链，影响 `cluster.py` 同源簇「第三方托管」判定；dnsx 给可靠 CNAME。
- 环境检查：`system_detect` 输出 `dnsx_cli_available`；`runtime_validate` 缺失只 warning（非 fatal，有 socket 兜底）；`env_guard` + collect MCP 脱敏白名单显示该字段。`docs/help.md` 新增 §2.3。新增 `tests/test_dnsx.py`（7 项：解析/缺失返 None/坏 JSON/多行合并/空输入 + `dns_lookup_batch` 的 dnsx 与 socket 回退两路）。
- 验证：全量 323 项通过、compileall 通过。dnsx 已 `go install`（`C:\Users\CCJ\go\bin\dnsx.exe`，go/bin 本就在用户 PATH，含 pdhttpx），真机核对 `-json` 字段 `host`/`a`/`cname` 与 `_parse_record` 完全匹配；`www.baidu.com` 拿到 CNAME `www.a.shifen.com`；socket 降级路径亦验证。挂账已消除。

## 最新完成（2026-06-06，CDN 判断统一收尾）

- 新增 `osint_ai/collectors/cdncheck.py`：封装 ProjectDiscovery `cdncheck` CLI，`CDNCHECK_PATH` 优先、默认 `cdncheck`；`classify_cdn()` 批量喂 IP，返回 `{ip: {cdn,waf,cloud,provider}}`；缺失/调用失败返回 `None`，空输入返回 `{}`，调用方据此回退手写 CDN 规则。
- `asset_verification.py` 已按三段流程接入：并发 DNS 解析 `_resolve_host` → 一次性 `_build_cdn_index` 调 cdncheck → `_host_results_from_resolved` 把 CDN 判定传给 `real_ip` 并回填 DNS 资产 `probable_cdn`/`cdn` tag；IP 资产也会进入 cdncheck（`_resolve_host` 对 IP 返回 `[host]`）。`real_ip.analyze_real_ip(..., cdn_override=...)` 在 override 非空时使用 cdncheck 口径，否则回退 `dns.is_probable_cdn`。
- 环境检查已收尾：`runtime/system_detect.py` 输出 `cdncheck_cli_available`；`runtime/runtime_validate.py` 在缺失时只给 warning（非 fatal，区别于 pdhttpx）；`runtime/env_guard.py` 与 collect MCP 脱敏白名单都已显示该字段。cdncheck 已 `go install`，三个 PD 工具（pdhttpx/dnsx/cdncheck）齐全，`check_env` 三项均 True、warnings 空。
- `docs/help.md` 新增 §2.2 cdncheck 安装/配置说明；缺失影响明确为“回退确定性手写规则，非致命”。新增 `tests/test_cdncheck.py` 覆盖命中、缺失返回 None、坏 JSON 跳过、空输入返回 `{}`。
- 验证：`python -m unittest discover -s tests -p "test_*.py"` 315 项通过；`python -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q` 通过；无 cdncheck 降级路径下，真实样本 `output/collect_agent/full_results/jssvc.edu.cn_2026-06-04_030316.json` 经 `assets_for_report` 分层仍为 confirmed=8 / pending=188 / low=4。
- 真机核对（已装 cdncheck，暴露并修复 2 个 bug）：① flag `-json` 应为 `-jsonl`（错则 cdncheck 报错、`classify_cdn` 返回 `{}`，导致所有 IP 误判非 CDN，比降级更糟）；② cdncheck 把 cloudflare 归 `waf` 非 `cdn`，故 `_parse_record` 新增 `edge = cdn or waf or cloud`，`asset_verification._build_cdn_index` 改用 `edge`，否则漏判最常见边缘。真机验证 cloudflare(waf)/google(cdn) 均 `edge=True`；新增 `tests/test_cdncheck.py::test_waf_counts_as_edge`。

## 最新完成（2026-06-06，探活流程优化删减）

- **删闲置 web 探活**：`alive_probe.py` 原有两套 web 探活，实际只用 pdhttpx(`httpx_probe.py`)。删除闲置的 `probe_target`/`async_probe_target`/`alive_probe`/`async_alive_probe` 及专属辅助(~260 行)，文件只剩 TLS/失败分类工具(`inspect_tls_certificate`/`classify_probe_failure`/`_classify_tls_error`)，由 `service_probe` 依赖。
- **alive_probe collector 彻底移除**：从 `dispatcher`、`agents/strategy_agent/schemas.py` 与 `osint_ai/schemas.py`(ALLOWED_COLLECTORS/enum/task 校验)、`strategy_generator.generate_tasks`、`worker_pool`、`ai_output_validation.validate_query_tasks`(原静默 continue 改显式报错，附带修复非法 collector 静默放过的漏洞)全部清除。task collector 体系现统一为四源 fofa/quake/zerozone/hunter，与核心约束对齐。**保留** `osint_ai/schemas.py` 的 `source_confidence` dns/real_ip(verify 产出资产来源层要用，勿混删)。
- **dispatcher 死分支清理**：`dns`/`real_ip` collector 分支走不到(策略不产、`query_tasks_only` 不放行)，已删；`dns_lookup`/`analyze_real_ip` 仍由 verify 阶段直接调用，函数本身保留。
- **real_ip 瘦身**：verify 唯一活跃调用已传 `include_live_cert=False`/`include_mx=False`，证书 SAN 在探活阶段 pdhttpx `-tls-grab` 已拿。删 `_cert_san_names`/`_mx_records` 及证书/MX 参数与逻辑。**保留** `historical` 逻辑(与 cdn_bypass 绑定，见待办 D 级)。
- **性能/一致性**：`_proc_timeout` 下限按目标数缩放(单目标 120→65s)；web 端口常量收敛为 `service_probe.WEB_PORTS`/`HTTPS_PORTS`；`_mark_attempted` 删死参数 `probe_targets`；`classify_tls_error`→`_classify_tls_error`(降 private)。
- **pdhttpx 转必装**：`runtime_validate` 把 `httpx_cli_available=false` 升为 fatal；`docs/help.md` 标 pdhttpx 为必装核心依赖。
- 全量 311 测试通过、compileall 通过；report reachability 分层不变(实测 nuist confirmed/pending/low 不变)。
- 已完成方案文档详见 git 历史；环境配置见 `docs/help.md`。

## 最新完成（2026-06-06，归一幂等治本修复）

- 治本修复 `normalize_legacy_assets` 不幂等：`osint_ai/normalizers/bridge.py` 新增 `_augment_tags()`，在「平台 record 重建」分支把原资产上 verification 阶段附加的标签（`WAF`/`cdn`/`证书`/`噪音资产`/`待验证` 等，这些不在平台原始 record 里）并回重建资产。修复前每次归一走 record 重建都会丢这些标签，导致 report 经 `assets_for_report`（对 collect `assets` 字段再归一一次）后 **WAF 标签 100% 丢失**（实测 nuist：12→0），`report_writer` 的 `_is_waf`(line 693)/`_is_cdn`(line 593) 退化，WAF 403 资产原因被误写成「非 WAF 403」、CDN/WAF 归第三方判定失效；且再多套一层归一会把 WAF 403 误降级为 low（踩 §5 红线）。
- 修复后实测 nuist：report 消费侧 WAF 12/12、cdn 11/11 全部保留；`normalize(normalize(x))` 的 tags 与可达性分层完全一致（幂等成立）。
- 新增回归测试锁红线：`tests/test_normalizers_bridge.py::test_verification_tags_survive_rebuild`、`test_normalize_is_idempotent`（WAF 403 二次归一仍为 pending）。全量 309 测试通过、compileall 通过。
- **注意**：`bridge.py` 被 report-agent / collect MCP 常驻进程加载，改动后需重启对应 server 才在 MCP 链路生效；CLI / 直接调用不受影响。
- 遗留（未做，无降级风险）：`workflow_full.py:49` / `workflow_dev.py:63` 的二次归一仍是冗余计算（`normalized_assets` 快照无人消费，report 从 `assets` 实时重算）；治本后已无 WAF 降级风险，可后续单独清理。

## 最新完成（2026-06-05，nuist full 阻塞修复）

- 修复 `osint_ai/normalizers/merge.py`：标量冲突桶现在跳过 `list` / `dict` 等不可哈希值，避免 `bucket.setdefault(value, [])` 在 full workflow 合并阶段崩溃；新增 `tests/test_normalizers_merge.py::test_unhashable_scalar_values_are_skipped`。
- 修复 `osint_ai/collectors/zerozone.py`：`_parse_zerozone_results()` 接受 `code` 为 `200` / `"200"` 的成功响应；新增 `tests/test_zerozone_collector.py::test_parse_code_200_response`。注意：当前进程、Windows User、Machine 环境均未配置 `ZEROZONE_KEY_ID`，本次无法打真实 0.zone API 验证原始 JSON，只能基于 `docs/API.md` 官方示例兼容修复。
- 修复 Hunter SOCKS 代理依赖：`.venv` 已安装 `socksio==1.0.0`，`requirements.txt` 显式增加 `socksio>=1.0.0`；已验证 `httpx.Client(proxy="socks5://...")` 不再在构造阶段抛 `ImportError`。
- 修复 report 实时重算可达性兼容：`osint_ai/normalizers/bridge.py::_legacy_sources()` 现在识别规范化资产的 `metadata.sources`，避免 `assets_for_report()` 二次归一化时丢失 `alive_probe` 来源导致 report 显示 0 confirmed；新增 `tests/test_normalizers_bridge.py::test_reachability_confirmed_from_metadata_sources`。
- 验证命令：`.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"`（307 项 OK）；`.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q`（OK）。
- nuist.edu.cn full 已跑通：`.venv\Scripts\python.exe main.py --target nuist.edu.cn --strategy output\strategy_agent\generated\nuist.edu.cn.iterated.json`。产物：`output/collect_agent/full_results/nuist.edu.cn_2026-06-05_235139.json`，`output/report_agent/nuist.edu.cn/report.md`，`asset_map.html`，`summary.json`。
- 本次运行环境实际情况：FOFA 未配置 `FOFA_EMAIL` / `FOFA_KEY`；ZeroZone 未配置 `ZEROZONE_KEY_ID`；Hunter 未配置 `QIANXIN_HUNTER_API_KEY` / `QAX_HUNTER_API_KEY` / `QIANXIN_HUNTER_KEY`，因此 17 个 query 任务中 Quake 成功 4 个、跳过 13 个。collect 结果：`asset_count=157`，`verification_summary.input_assets=127`，`alive_probe_assets=118`，`alive_probe_failures=8`。
- 按 `CLAUDE.md §2.1` 已读取摘要、生成 AI 资产语义分类、校验并保存 `output/report_agent/nuist.edu.cn/classification.json`，再带 `classification_path` 重新生成报告。报告分层：已确认可达 66、待验证 81、低质量 10；分类覆盖 157 个资产：认证 4、教学教务 22、图书馆 5、院系 32、OA 5、VPN 2、门户 65、基础设施 12、噪音 10。

## 旧的最近完成（保留）
- 特征库去冗余（治本：改写入逻辑 + 回填历史）：`agents/strategy_memory_agent/feature_store.py` 三处瘦身——(1) term 不再存 `value`（key 即 value，`_iter_features` 早已 `record.get("value") or key` 兼容）；(2) lesson 溯源句不再逐 term 冗存（原 `_update_feature` 给每个 term `_append_unique("examples", lesson.lesson)`，同一句被复制到该轮所有 term，实测 982 条 examples 去重后仅 17 句、重复率 98%），改为去重上移到 store 顶层 `examples` 池（上限 `MAX_STORE_EXAMPLES=50`）；(3) 新增保守 `STOPWORDS`，`_clean_term` 整词命中即丢（the/and/welcome/page/test/http… 领域词 China/Education/Research 保守保留）。`_record_alias` 改用传入 canonical 比较（不再依赖被删的 `value`）。同步修 `scripts/backfill_feature_store_canonical.py`（不再写回 `value`/term 级 `examples`，`_record_alias` 加 canonical 参数），否则它会把冗余加回。新增一次性结构回填工具 `scripts/prune_feature_store.py`（默认 dry-run，`--write` 落盘：删 term 级 value/examples、溯源句上移、丢停用词 term）。已对真实库落盘：education `output/strategy_memory_agent/strategy_features/education-lessons.json` 626.7→355.2 KB（value_removed=790、examples_removed=790、停用词 term 删 28、examples 池 17），enterprise 同步瘦身；`feature_store_to_hints` 检索照常返回 hints。新增/更新测试：`test_feature_store_merge`（锁 term 无 value/examples、store 有 examples 池、停用词过滤）、新增 `test_prune_feature_store`；全量 211 测试通过、compileall 通过。注意：memory-agent MCP 常驻，改动后需重启该 server 生效。
- 报告输出路径规范化（减少文件夹）：同一目标的所有报告产物收敛到单棵树 `output/report_agent/<target>/`，固定四个文件 `report.md` / `asset_map.html` / `summary.json` / `classification.json`，每次覆盖、不留历史，不再分 `reports/`、`latest/`、`classifications/` 三棵并列树，也不再按 `run_id` 堆子目录。`agents/report_agent/report_writer.py` 删除 `_update_latest` 与文件复制，新增 `target_output_dir(target)` 统一目录并 sanitize 目标名；返回 `paths` 去掉 `latest_md` / `latest_json` / `latest_asset_map`，只保留 `report` / `asset_map` / `summary`。`osint_mcp/report_server/tools.py`：`save_asset_classification` 写到 `<target>/classification.json`（复用 `target_output_dir`，删除 `CLASSIFICATION_ROOT` 与未用的 `_safe_segment`），`list_reports` 基目录改为 `REPORT_ROOT`，`classification_path` 校验放宽到 `output/report_agent` 下。`apps/cli/main.py` full 模式改打印 `asset_map.html` 路径（原 `latest.md`）。`server.py` 两处工具描述、CLAUDE.md §2.1/§5 路径示例同步更新。`tests/test_asset_map_renderer.py` 改断言无 `latest_asset_map`、产物落在 `<target>/`。206 测试全过、compileall 通过。**注意：report-agent MCP 是常驻进程，改动后需重启该 server 才生效；旧的 `output/report_agent/{reports,latest,classifications,report_link_check,report_trim_check}/` 目录是历史产物，可本地删除（均在 gitignore 的 output/ 下）。**
- 采集后验证链路修复：`alive_probe` 探测资产现在在 metadata 记录 `probe_origin`；`agents/collect_agent/asset_verification.py` 会把本轮 alive_probe 的状态码、标题、final_url、redirect_chain、favicon_hash、content_type、tls 等证据回填到触发探测的原始资产，并把 `alive_probe` 写入 `raw.merged_sources`。同主机重定向（如 `http://h:9090` -> `/login.jsp`）的探测资产会被消费掉，不再产生重复条目；跨主机重定向仍保留探测资产。`verify_assets_sync/async` 返回签名保持 `(assets, summary)`，`summary["alive_probe_assets"]` 仍统计成功探测总数。新增 `tests/test_asset_verification_enrich.py` 覆盖同主机回填消重、跨主机保留、裸域名 best probe 选择、回填后 `_asset_layer == confirmed`、无探测结果 noop；关键回归与全量测试均通过。
- 流程修复（只改文档 + 记忆，未动 Python 代码，测试基线不变）：明确“**生成报告 / asset_map.html 默认必跑 AI 资产分类链路**”。根因是 `generate_report` 不传 `classification_path` 时代码只走确定性归属兜底，只分「本校资产 / 第三方」两组，出不来业务架构分类（认证 / OA / VPN / 教务 / 支付 / 邮件 …），用户会以为“分类没了”。已把 CLAUDE.md §2.0 第 5 步、§2.1 第 6.0 步、§2.4 检查表里的资产分类从“可选”提升为“默认必跑”（仅用户明确“纯采集 / 不要分类 / 快速出报告”才跳过；不得用“没说要分类”当跳过借口），并写入记忆 `report-default-with-classification`。已用重庆移通学院 `cqytxy.edu.cn` 最新 full 采集结果实跑完整链路验证：`asset_classification`(AI) -> `validate_asset_classification`(valid) -> `save_asset_classification` -> `generate_report(带 classification_path)`，`asset_map.html` 恢复 11 个业务类目（门户 / 认证 / VPN / OA / 教务 / 院系 / 支付 / 邮件 / API / 基础设施·真实IP / 噪音）+ 第三方旁站侧栏，未单列资产由代码归入“本校资产（兜底）”不丢失。
- 修复 `asset_map.html` 渲染器口径冲突（`agents/report_agent/asset_map_renderer.py`）：把"可达性"与"业务高价值"两个维度拆开。`STATUS_META` 由原 high/ok/risk/noise 四态改为与 `report.md`（`_layer_assets`）同源的三层可达性 `ok=✅已确认可达 / pending=🟡待验证 / noise=⛔低质量`；`_asset_status` 直接映射 layer（删除 `_looks_risky`，不再把"是 VPN/admin"误判为"当前不可达"，不再把待验证默认涂成 high）；新增 `_map_asset` 给每个资产加独立 `highValue` 字段（来自 `is_high_value`/`_is_high_value`），高价值清单与卡片 ⭐ 角标均改用该字段、与可达性正交；第三方/旁站归属（`ownership in {third_party, unrelated}`）的资产从类目卡片移除、只在右侧侧栏出现，侧栏状态也统一走 `_asset_status`，消除"同一资产卡片 ok / 侧栏 noise"矛盾；`_asset_desc` 修匹配顺序——`infrastructure` 类目整体返回"真实IP"、"财务/支付"提到 SSO 前（修"统一支付平台"被误判 SSO）、`api` 类目返回"API"（修被判"管理端口"），JS `kindOrder` 增加"API"。已用重庆 `cqytxy.edu.cn` 样本重新生成验证：状态集合仅 `{ok,pending,noise}`、WebVPN 组为 🟡待验证、支付平台 desc=财务、API desc=API、真实IP 段 desc 统一、第三方仅在侧栏且状态一致。`tests/test_asset_map_renderer.py` 断言已同步三层模型。**注意：report-agent MCP 是常驻进程，改动后需重启该 server 才会生效；本次重庆报告是用本地新进程 `generate_report_from_collect_result` 重新生成覆盖的。**
- Markdown 报告渲染已精简：`osint_ai/ai/report_writer.py` 删除第 3/4/5 节资产表与第 6 节高价值入口中的 `verified_by`、`confidence` 列，保留“来源”；第 4/5 节新增“原因”列并复用 `_reachability_analysis` 的原因部分，第 4 节在有分类 JSON 时新增“业务类目”列；删除原 `5.1 不可达与受限资产分析`，后续建议缩为 3 条；`report.md` 的“资产架构图”不再额外生成 Mermaid 或内联 HTML，只链接同目录 `asset_map.html`，完整图形由 report-agent 同步生成的单文件 HTML 承担。已用 `output/collect_agent/full_results/lygtc.edu.cn_2026-06-02_180007.json` + `output/report_agent/classifications/lygtc.edu.cn/latest.json` 生成 `output/report_agent/report_link_check/reports/lygtc.edu.cn/lygtc.edu.cn_2026-06-02_180007/report.md` 与同目录 `asset_map.html` 验证：`report.md` 包含 `[打开资产架构图 asset_map.html](asset_map.html)`，无 Mermaid / 无内联架构图 HTML，`asset_map.html` 正常生成。
- report-agent 新增“AI 资产语义分类 + 资产架构图”能力：新增 prompt-only skill `agents/report_agent/skills/asset_classification/`，代码不调 LLM，只消费 skill JSON；新增 `validate_asset_classification` 确定性校验器并暴露到 report-agent MCP；新增 `save_asset_classification` 写入 `output/report_agent/classifications/<target>/`；`generate_report` 支持可选 `classification_path`；报告在有合法分类 JSON 时输出“资产语义分类(AI)”表、待验证资产 AI 语义原因列、分组 Mermaid“资产架构图”，分类无效时使用确定性弱分类兜底，未传分类时保持旧报告形态。`generate_report` 现在还会同步生成单文件 `asset_map.html` 网络资产测绘架构图（数据在顶部 `const data`，纯 HTML/CSS/JS，无外部依赖），返回 `paths.asset_map` 与 `paths.latest_asset_map`；report-agent 的报告列表/读取工具已允许 `.html`。`asset_map.html` 底部高价值清单按 `本校/本单位资产` 与 `第三方/旁站·非本单位` 分组，资产后只写 `VPN` / `SSO` / `OA` / `真实IP` 等业务种类并按种类排序，不再把归属词写到资产后。项目根新增通用 Skill `asset-mapping-viz/`，用于把任意目标资产列表转成 data JSON 并套用 `assets/template.html` 生成离线 HTML 可视化，规则拆在 `references/`。
- 新增 AI 输出确定性校验层：`osint_ai/ai/ai_output_validation.py`，为每类 AI/skill 产物提供统一签名 `validate_xxx(obj) -> list[str]`（空=合法）的纯函数校验器，目的是“让 AI 稳定输出结构化结果”——代码不调 LLM，提供确定性纠错信号供 agent 自检重生成、失败回退。已覆盖：`validate_query_syntax`/`validate_query_tasks`（query 字符串引号/括号配对、平台字段名白名单、scope 绑定、size≤100；zerozone domain 裸值豁免 scope 强制）、`validate_target_profile`、`validate_query_intents`（每 intent 必含非空 scope、score 6 维∈[0,1]）、`validate_learning_profile`、`validate_alias_map`（confidence∈[0,1]、canonical 可为 null）。**已硬接入安全边界**：`strategy_bridge.validate_strategy_tasks` 现在在结构校验之上追加 `validate_query_tasks`，AI 漏引号/缺 scope/未知字段/越界 size 的 query 在入队前必被拦下并触发兜底。其余 4 个 validator 已暴露为 MCP 自检工具（strategy_server：`validate_target_profile` / `validate_query_intents`；learning_server：`validate_learning_profile`；memory_server：`validate_alias_map`），均返回 `{valid, errors}` 供 agent 输出后自检、不过则按 errors 重生成。注意 query 校验同时接入了**两份** strategy_bridge：workflow 走 `osint_ai/ai/strategy_bridge.py`，MCP 走 `agents/strategy_agent/strategy_bridge.py`，两份的 `validate_strategy_tasks` 都追加了 `validate_query_tasks`，并有集成测试锁住防漂移。新增 `tests/test_ai_output_validation.py`（35 用例）。
- 后置验证提速：`asset_verification.py` 的 `verify_assets_sync` / `verify_assets_async` 把逐 host 串行的 DNS + real_ip 改为按 `probe_workers` 并发（sync 用 `ThreadPoolExecutor`，async 用 `asyncio.to_thread` + `gather`），并新增 `_verify_one_host` / `_accumulate_host_results`，按 hosts 原始顺序聚合，`summary` 计数与资产顺序保持确定。`real_ip.analyze_real_ip` 新增 `precomputed_dns` 参数，复用本轮已查的 DNS 结果，避免对同一 host 二次 `dns_lookup`（不可达目标上会白烧一次超时）；传 `None` 时保持原行为。验证总耗时从“去重后唯一 host 数 × 单 host 串行超时之和”降为“约 ceil(host 数 / probe_workers) 批的最慢者”。未改采集语义、可信度判定、策略与超时配置。
- `main` 已快进覆盖原功能分支内容，并推送到 GitHub。
- 新增 0.zone / 零零信安采集器：`osint_ai/collectors/zerozone.py`。
- 新增奇安信鹰图 / Hunter 采集器：`osint_ai/collectors/hunter.py`，接口为 `https://hunter.qianxin.com/openApi/search`。
- 修正：Hunter 采集器从境外 `api.hunter.how` 改为奇安信官方鹰图接口（`search` 参数 URL 安全 Base64、`is_web=3`、返回 `data.arr`、字段映射 component/company/number/isp 等）；环境变量改为奇安信专用名 `QIANXIN_HUNTER_API_KEY`（兼容 `QAX_HUNTER_API_KEY` / `QIANXIN_HUNTER_KEY`），不再使用通用的 `HUNTER_API_KEY` / `HUNTER_KEY` / `HUNTER_TOKEN`。
- 安全：Hunter 代理连接信息（host/port/账号/密码）从 config.ini 明文迁移到环境变量 `HUNTER_PROXY_*`。经核实，真实代理地址/账号/密码只存在于本地未提交的工作区改动中，从未进入任何提交（全历史 `git grep` / `-S` 零命中，HEAD 版本为占位值），GitHub 远端干净，无需重写历史。`run_collect` 之前卡住的根因即该代理（无效/不可达）握手超时叠加重试，现 enabled 无 host 时自动直连。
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

## 动态源策略

动态源策略是“策略生成阶段的采集源选择与意图拆分规则”，不是业务策略，也不是安全策略。

规则如下：

```text
基础测绘意图 -> fofa + quake
当前运行进程能读到 ZEROZONE_KEY_ID -> 追加 0.zone 组织关联 / 攻击面意图
当前运行进程能读到奇安信鹰图 / Hunter key -> 追加 hunter 国内补充测绘意图
full mode 调度顺序 -> fofa / quake / zerozone 先跑，hunter 后跑
```

为什么这样设计：

- FOFA 和 Quake 是基础默认源，始终保留。
- 零零信安需要 `ZEROZONE_KEY_ID`；0.zone 不复用 FOFA/Quake 测绘意图，而是单独生成组织关联 / 攻击面查询。
- 奇安信鹰图 / Hunter 需要 key；优先读取 `QIANXIN_HUNTER_API_KEY`，兼容 `QAX_HUNTER_API_KEY` / `QIANXIN_HUNTER_KEY`。没有密钥时生成 hunter 任务只会被跳过，产生无效任务和噪音。
- 有 `ZEROZONE_KEY_ID` 时自动加入 0.zone，提高组织关联召回。
- 有 Hunter 密钥时自动加入 hunter，作为国内补充源。
- 没密钥时自动回落到双源，保持采集稳定。

影响范围：

- `query_builder.default_intent_collectors()`
- `query_builder.expand_zerozone_org_intents()`
- `query_builder.hunter_intent_collectors()`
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
- 奇安信鹰图 / Hunter key 必须配置在启动项目、MCP 或 `cc` 的当前运行环境中，推荐变量名为 `QIANXIN_HUNTER_API_KEY`。
- Hunter 代理只看 `apps/config/config.ini` 的 `[proxy.hunter] enabled`；开关为 `true` 时才通过 `osint_ai.proxy` 读取 SOCKS5 配置。代理地址 / 端口 / 账号 / 密码改为从环境变量读取（`HUNTER_PROXY_HOST` / `HUNTER_PROXY_PORT` / `HUNTER_PROXY_USERNAME` / `HUNTER_PROXY_PASSWORD`，账号密码兼容 `_USER` / `_PASS`），config.ini 不再保存明文，仅作旧配置兜底。`enabled = true` 但无 `HUNTER_PROXY_HOST` 时自动回退直连，避免卡在无效代理上。
- Hunter 代理配置只影响 Hunter，不影响 FOFA、Quake、zerozone、DNS、real_ip、alive_probe。
- 写在 `.env` 文件里不会自动生效，因为当前项目不加载 `.env`。
- `check_env` 检查的是“项目进程的运行环境”，不是项目文件里是否保存了 key。

## 常用验证命令

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents apps osint_ai osint_mcp runtime scripts tests main.py -q
```

快速验证动态源：

```powershell
python -c "from agents.strategy_agent.strategy_generator import generate_tasks; print([t['collector'] for t in generate_tasks('example.com')])"
```

期望结果：

- 未配置可选 key：`['fofa', 'quake']`
- 已配置 `ZEROZONE_KEY_ID`：结果包含 `zerozone`，且 zerozone 任务带 `source_role=organization_attack_surface`
- 已配置奇安信鹰图 / Hunter key：结果包含 `hunter`
- 两者都配置：结果包含 `fofa / quake / zerozone / hunter`，full mode 中 Hunter 在第二阶段调度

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

- 已完成确定性 query 语法检查器（`ai_output_validation.validate_query_syntax`），并接入 `validate_strategy_tasks`。
- 已完成 AI 输出校验闭环：5 类 AI 产物各有确定性 validator。
- 已完成（2026-06-07）：泛解析探活前剪枝 + 探活后塌缩（含多根域/顶点通配/WAF 状态保护）、域名↔IP 双向引用(B1)、IP 归属兜底修正(B2)、AI 分类输入补 `resolved_domains`/`real_ips`、`dev=full` 管线统一。
- 🟢 可选优化（未做，纯性能、与功能正交）：探测层提速 —— A 轴(DNS/cdncheck/real_ip)∥B 轴(探活)并发；`service_probe` 串行改线程池；`cdn_bypass` 每域名子进程并发；裸域名 https+http 双探交 pdhttpx 自判。
- 可选：灰度开启 education 分类的 `semantic_dedup=true` 并实跑评估。
- 🟡 **待决策（探活 D 级）**：`cdn_bypass` 在当前架构下恒空——候选 IP 来自 real_ip 的 `historical_ips`，但采集链路从不喂历史 DNS，故 `_candidate_ips` 恒空、`cdn_bypass` 永远返回 `[]`。路线 X（删 `cdn_bypass` + real_ip 历史逻辑 + `httpx_probe_hostbound`）或路线 Y（接历史 DNS 源激活），待定；已完成方案文档详见 git 历史。
- 🟡 **待确认**：有 `ZEROZONE_KEY_ID` 的运行环境中再打一次真实 0.zone API，确认成功响应原始 `code` 字段；本次环境无 key，代码已兼容 `200` / `"200"`。
- 🟡 **待修正**：ZeroZone 查询语法 `_zerozone_field` 中 `domain` 键缺字段前缀、`title`/`service` 操作符与 API 文档不一致，详见 `docs/API.md` 0.zone 节「代码对照」表。
