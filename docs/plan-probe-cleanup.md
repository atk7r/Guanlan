# 探活流程优化删减方案（路线 A）

> 交接 codex 执行。本方案只针对 **httpx + 后续探活流程**。路线已定为 **A：删干净闲置探活，pdhttpx 转必装依赖**。
> 全程遵守 `CLAUDE.md` 约束：中文叙述、代码不调 LLM、纯函数优先、不读 `.env`、不输出 secret、测试用标准库 `unittest`。
> 改动后必跑：`unittest discover` 全量 + `compileall`。注意 collect/report MCP 常驻进程，改完需重启对应 server。

---

## 0. 背景

探活链路里存在**两套 web 探活实现**，只有一套在跑：

- **在用**：`osint_ai/collectors/httpx_probe.py`（调外部 pdhttpx 子进程）。verify 主链路只用这套。
- **闲置（死代码）**：`osint_ai/collectors/alive_probe.py` 的 `probe_target` / `async_probe_target` / `alive_probe` / `async_alive_probe`（纯标准库 urllib + httpx 库，约 260 行）。

路线 A：删掉闲置那套，承认 pdhttpx 为必装核心依赖（它一次拿全 CDN/WAF/favicon/TLS，是探活质量的核心）。

---

## 1. 第 1 步：先验证边界（零风险，必须先做）

删除前 codex 必须确认以下「死代码」判断在当前代码库成立（本方案基于审查得出，执行时复核防漂移）：

1. `agents/collect_agent/dev/workflow_dev.py` 的 `_confirm_assets_concurrently` **无任何生产调用**（仅函数定义 + `tests/test_collect_dev_dry_run.py` 的 patch）。`grep -rn "_confirm_assets_concurrently"` 应只命中定义处与测试。
2. 因 1 成立，`_confirm_asset` / `_dead_confirmation` / `_confirmation_score` / `_confirmed_statistics` 同属该废弃 dev 确认路径，互相引用、不被 `_execute_dev_tasks` 主流程触达。
3. `osint_ai/dispatcher.py` 的 `alive_probe` 分支永不触发：`query_tasks_only` 只放行 fofa/quake/zerozone/hunter，策略禁止 `alive_probe` 任务。

任一条不成立则停下，先在本文件记录差异，再决定是否调整删除范围。

---

## 2. 第 2 步：删除清单

### 2.1 `osint_ai/collectors/alive_probe.py`

**删除**（闲置 web 探活及其专属辅助）：

- `probe_target`、`probe_target_with_failure`
- `alive_probe`、`alive_probe_with_failures`
- `async_probe_target`、`async_probe_target_with_failure`
- `async_alive_probe`、`async_alive_probe_with_failures`
- `_async_favicon_hash`、`_favicon_hash`、`_open_url`、`TrackingRedirectHandler`
- `_extract_title`、`_declared_charset`、`_normalize_url`（确认仅被上述函数与 `inspect_tls_certificate` 引用后再删；若 `inspect_tls_certificate` 仍用 `_normalize_url`，则保留它）

**保留**（被 `service_probe` / 其它模块实际依赖，务必不动）：

- `inspect_tls_certificate`（service_probe 用）
- `classify_probe_failure`（service_probe 用）
- `classify_tls_error`、`_tls_error_from_exception`、`_safe_tls_label`（上面两个的依赖）
- `TLSError` 类型别名、`TITLE_RE` 视保留函数是否引用决定

预期：文件从 ~444 行缩到 ~120 行，只剩 TLS/失败分类工具。

> 可选（不强制）：文件已名不副实，可改名为 `osint_ai/collectors/tls_utils.py`。改名须同步更新唯一 import 方 `osint_ai/collectors/service_probe.py:15`（`from osint_ai.collectors.alive_probe import ...`）。为降低改动面，**首版建议保留原文件名**，只瘦身。

### 2.2 `agents/collect_agent/dev/workflow_dev.py`

- 删 `_confirm_asset`、`_confirm_assets_concurrently`、`_dead_confirmation`、`_confirmation_score`、`_confirmed_statistics`（确认 1/2 成立后）。
- 删 import：`from osint_ai.collectors.alive_probe import inspect_tls_certificate, probe_target`（删除后该模块不再引用这两者；若仍有残留引用则保留对应名）。

### 2.3 `osint_ai/dispatcher.py`

- 删同步 `dispatch_task` 的 `elif task.collector == "alive_probe":` 分支（line ~89-90）。
- 删异步 `async_dispatch_task` 的 `elif task.collector == "alive_probe":` 分支（line ~169-170）。
- 删 import：`from osint_ai.collectors.alive_probe import alive_probe, async_alive_probe`。
- **保留** `dns` / `real_ip` 分支：它们调用的 `dns_lookup` / `analyze_real_ip` 仍是通用能力（verify 阶段虽直接调用、不经 dispatcher，但保留分支不增加死探活、风险低）。如需进一步精简可单列任务评估，本方案不动。

### 2.4 测试

- `tests/test_alive_probe.py`：删除针对 `probe_target_with_failure` 等已删函数的用例；保留/迁移对 `inspect_tls_certificate`、`classify_probe_failure`、`classify_tls_error` 的覆盖（若原文件无则在合适测试文件补齐）。
- `tests/test_collect_dev_dry_run.py`：移除对 `_confirm_assets_concurrently` 的 patch（line ~77），确保用例仍覆盖 `_execute_dev_tasks` 主流程。

---

## 3. 第 3 步：pdhttpx 转必装（路线 A 的配套）

pdhttpx 缺失时 `httpx_probe` 返回空 + 全部 unreachable，会让所有 web 资产掉出「已确认可达」。删掉降级实现后，必须把缺失暴露清楚：

- `runtime/system_detect.py`：`check_env` 输出已含 `httpx_cli_available`。在 `validate_environment`（`runtime/runtime_validate.py`）里把 `httpx_cli_available=false` 升级为**显著告警**（如归入致命/必修项），让 CLI 与 MCP `check_env` 都明确提示「pdhttpx 未安装，web 探活不可用，已确认可达将全部缺失」。
- `help.md`：把 pdhttpx 从「可选」改为「必装核心依赖」，说明缺失后果。
- 不改 `httpx_probe` 的「缺失安静返回」契约（避免抛异常中断采集），只在环境检查层强提示。

---

## 4. 第 4 步：性能优化（独立于删除，可并行）

### 4.1 real_ip 在 verify 阶段停掉重复的证书/MX 抓取

- `osint_ai/collectors/real_ip.py::analyze_real_ip` 默认 `include_live_cert=True`、`include_mx=True`。
- `agents/collect_agent/asset_verification.py::_verify_one_host` 调用时未覆盖默认，导致**每个 host 多一次 TLS 握手 + 一次 MX DNS**。证书 SAN 在探活阶段 pdhttpx `-tls-grab` 已拿，属重复。
- **改法**：`_verify_one_host` 调 `analyze_real_ip(..., include_live_cert=False, include_mx=False)`（或仅对疑似真实 IP 目标开）。不改 `analyze_real_ip` 默认值，只在 verify 调用点关闭，保持其它调用方行为不变。
- 验证：不可达目标的单 host 验证耗时应下降（少两次网络往返）。

### 4.2 `_proc_timeout` 下限缩放

- `osint_ai/collectors/httpx_probe.py::_proc_timeout` 返回 `max(120, per_timeout*waves+60)`，单目标 dev 也最少等 120s 才判 pdhttpx 卡死。
- **改法**：下限按目标数缩放，例如 `max(min(120, 30 + per_timeout*waves), per_timeout*waves+60)`，或把下限参数化（settings）。目标是少量目标时上限更紧，不影响大批量。

---

## 5. 第 5 步：一致性收敛（收尾）

- **web 端口常量收敛**：`service_probe.is_web_port` = `{80,443,8080,8443,8000,8888}`，`asset_verification._probe_plan_for_asset` 里 https 判断用 `{443,8443}`。两处分散。建议把「web 端口集合」与「https 端口集合」收敛为单一常量来源（放 `service_probe` 或公共常量模块），两处引用同一份。
- **favicon / CDN 口径**：路线 A 删除闲置探活后，favicon 只剩 pdhttpx 的 mmh3 一套，md5/mmh3 分裂问题自然消失，无需额外处理。CDN 判断双轨（dns 手写表 vs cdncheck）属另一独立方案（见 `方案 ①`），不在本方案范围。

---

## 6. 验收标准

1. `alive_probe.py` 不再含任何 web 探活函数；只剩 TLS/失败分类工具，且 `service_probe` 正常 import。
2. dispatcher 无 `alive_probe` 分支；workflow_dev 无废弃确认路径；无悬空 import。
3. verify 主链路行为不变：web 走 httpx_probe、非 web 走 service_probe、回填消费/可达性分层与改前一致（用一份真实 collect 结果对比 reachability 分层数不变）。
4. `check_env` 在 pdhttpx 缺失时给出显著告警；安装后 `httpx_cli_available=true`。
5. real_ip 在 verify 阶段不再抓证书/MX（4.1）；`_proc_timeout` 少量目标下限收紧（4.2）。
6. 全量 `unittest discover -s tests -p "test_*.py"` 通过；`compileall` 通过。

---

## 7. 执行顺序

```
第 1 步  验证边界（死代码三条判断）          ← 不改代码，先复核
第 2 步  删除闲置探活 + 废弃确认路径 + 死分支   ← 主删减
第 3 步  pdhttpx 转必装（check_env 告警 + help.md）
第 4 步  性能：real_ip 关证书/MX、_proc_timeout 缩放   ← 可与 2/3 并行
第 5 步  一致性：端口常量收敛                 ← 收尾
每步后跑 unittest + compileall；MCP 改动后重启 server
```

---

## 8. 不做 / 出范围

- 不引入新依赖、不联网。
- 不改 `httpx_probe` 「pdhttpx 缺失安静返回」的契约（只在环境检查层强提示）。
- 不动 CDN 双轨判断（独立方案）。
- 不动 dispatcher 的 `dns`/`real_ip` 分支（通用能力，保留）。
- 不改采集语义、可信度判定、策略与超时配置之外的行为。
