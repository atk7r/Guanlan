# CDN 判断统一方案 — 独立 cdncheck 二进制

> 交接 codex。目标：用 ProjectDiscovery **cdncheck** 独立 CLI，在探活前对所有资产统一判 CDN/WAF/Cloud，替换 `dns.py` 的手写关键词/IP 前缀表，全链路单一口径。
> 关键利好：httpx 的 `-cdn` 内部就是 cdncheck 库，所以独立 cdncheck 与 httpx 探活**天然同源**——不必关 httpx `-cdn`，两边结果一致、互补。
> 约束同前：中文、纯函数优先、不读 `.env`、不联网下载、测试用 `unittest`。每步后 `unittest discover` + `compileall`；MCP 改动后重启 server。

---

## 0. 现状与问题

- `dns.py::is_probable_cdn` 用手写 `CDN_CNAME_KEYWORDS` + 硬编码 IP 前缀 `CDN_ASN_HINTS` 判 CDN，被 `real_ip`（探活前，决定候选 IP 的 tag/confidence/signal）、`dns_lookup`（cdn tag）、`semantic_cleaner` 消费。
- httpx 探活用 `-cdn`（cdncheck）判 web 资产，结果 `cdn_type`/`cdn_name` 被 `cdn_bypass`、`report._is_cdn_asset`（优先）消费。
- 两套口径不一致：手写表覆盖不全、易过时；cdncheck 只覆盖探活成功的 web 资产。

## 1. 新增依赖：cdncheck 二进制

- ProjectDiscovery cdncheck（`github.com/projectdiscovery/cdncheck`），独立 CLI。和 pdhttpx 同风格。
- 路径解析：环境变量 `CDNCHECK_PATH`，默认 `cdncheck`（PATH 查找）。缺失时**降级**（见 §4），不抛异常、不中断采集。
- `help.md`：新增 cdncheck 安装说明（`go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest` 或 releases 下载），与 pdhttpx 并列为探活增强工具（缺失降级，非 fatal）。
- `runtime/system_detect.py`：`detect_environment` 增加 `cdncheck_cli_available`（仿 `_httpx_cli_available`）。`runtime_validate` 里**仅告警、不 fatal**（缺失时退回 dns 兜底，仍可跑）。

## 2. 新模块：`osint_ai/collectors/cdncheck.py`

仿 `httpx_probe.py` 的子进程封装，纯确定性、不调 LLM：

- `resolve_cdncheck_bin()` / `cdncheck_available()`：环境变量优先，仿 `resolve_httpx_bin`/`httpx_available`。
- `classify_cdn(ips: Iterable[str]) -> dict[str, dict]`：**批量**把 IP 列表喂给 `cdncheck -json`（stdin 或 `-i`），解析每行 JSON，返回 `{ip: {"cdn": bool, "waf": bool, "cloud": bool, "provider": str}}`。
  - 子进程：`capture_output`、`text=True`、`encoding="utf-8"`、`errors="replace"`、超时（仿 `_proc_timeout`），`check=False`。
  - **防御性解析**：cdncheck 各版本 JSON 字段名可能不同（`input`/`ip`、`cdn`/`cdn_name` 等），按实际 `cdncheck -json` 输出对齐，缺字段安全跳过。
  - 缺失/调用失败：返回 `{}`（空 dict），由调用方走 dns 兜底（§4）。
- 测试 `tests/test_cdncheck.py`：mock 子进程输出，覆盖 cdn/waf/cloud 命中、非 CDN、二进制缺失降级、坏 JSON 跳过。

## 3. 流程重排（`asset_verification.py`）

现状：`_verify_one_host` 并发，每 host 内 DNS → `analyze_real_ip`（内部调 `dns.is_probable_cdn`）。

改为「先全量 DNS 收集 IP → 一次批量 cdncheck → 再 real_ip」，避免每 host 起子进程：

1. `verify_assets_sync/async` 入口：先对所有 unique host 并发 DNS（保留现有并发），收集所有 IP + host→(a_records, cnames) 映射。
2. 汇总全部 IP，**一次** `cdncheck.classify_cdn(all_ips)`，得 `ip → cdn_info` 索引。
3. 由 ip 索引聚合出 `host → cdn_info`（该 host 的任一 IP 命中 CDN 即视为 CDN；保留 provider）。
4. real_ip 改为接收 `cdn_info`（§5），不再内部判。
5. 分流、探活、回填不变。httpx `-cdn` **保留**（同源 cdncheck，web 资产即时判，零额外成本）。

> 实现提示：这会把「DNS」与「real_ip」从 `_verify_one_host` 里拆成两阶段（先全量 DNS+cdncheck，再 real_ip）。注意保持结果按 host 原序聚合、summary 计数确定。

## 4. 降级（cdncheck 缺失/失败）

- `classify_cdn` 返回 `{}` 时，调用方对每个 host 回退到**保留的** `is_probable_cdn`（暂不删，作兜底）——即 cdncheck 在则用 cdncheck，不在则用旧手写表。
- 这样不强制 cdncheck，缺失时行为与现状一致，安装后自动升级口径。

## 5. 消费点改造

- `real_ip.py::analyze_real_ip`：新增形参 `cdn_info: dict | None = None`。若提供则用它判 `probable_cdn`（及 provider）；否则回退 `is_probable_cdn(cnames, a_records)`。tag/confidence/signal 逻辑不变，只换 CDN 信号来源。
- cdn 结果**回填资产**：dns/real_ip 资产的 `tags`（命中加 `"cdn"`）+ `metadata`（`probable_cdn`、可选 `cdn_name`），供 `semantic_cleaner` 与 `report._is_cdn_asset` 的 tag 回退消费。
- `dns.py`：`dns_lookup` 的 cdn tag 来源改为「调用方回填」而非内部 `is_probable_cdn`——`dns_lookup` 退化为纯解析（职责分离）。**暂保留** `is_probable_cdn`/`CDN_CNAME_KEYWORDS`/`CDN_ASN_HINTS` 作 §4 兜底，待 cdncheck 稳定后再评估删除（单列后续）。
- `report_writer._is_cdn_asset`、`semantic_cleaner`：不改（数据来源变了，消费逻辑不变）。

## 6. httpx `-cdn` 去留

- **保留**（推荐）：与独立 cdncheck 同源，web 资产探活时即时判，零额外成本；前置 cdncheck 负责全覆盖（IP/非web/探活失败/real_ip 候选）。两者一致、互补。
- 不建议关：关了 web 资产就丢 `cdn_type`，report 优先级链断裂。

## 7. 验收

- cdncheck 在 PATH/`CDNCHECK_PATH` 时：dns/real_ip 资产的 CDN 判断来自 cdncheck，与 httpx `cdn_type` 口径一致（同一 IP 两边结论相同）。
- cdncheck 缺失时：回退手写表，行为与现状一致（降级不报错）。
- real_ip 消费点行为不变（只换 CDN 信号来源）。
- 全量 `unittest` + `compileall` 通过；真实样本 report reachability 分层不变。

## 8. 出范围 / 后续

- 本方案**不删** `is_probable_cdn` 手写表（留作兜底）。待 cdncheck 在生产稳定后，单列任务评估彻底删除手写表。
- 不联网下载 cdncheck 数据；二进制由运维安装。
- 不改可达性判定、策略、超时配置之外的行为。
