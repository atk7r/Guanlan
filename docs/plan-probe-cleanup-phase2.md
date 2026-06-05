# 探活流程清理 · 第二批（残留死代码 + 架构发现）

> 交接 codex。第一批（`plan-probe-cleanup.md`）删掉闲置 web 探活后，对探活链路做死代码扫描，发现以下残留。
> 分级：**A 级**零风险直接做；**B 级**死分支+连锁、删需确认；**D 级**架构决策点，**本方案不动手**，待用户拍板。
> 约束同第一批：中文、纯函数优先、不引依赖、不读 `.env`、测试用 `unittest`。每步后跑 `unittest discover` + `compileall`；MCP 改动后重启 server。

---

## A 级：零风险删除（确凿死代码，立即可做）

### A1. `_mark_attempted` 的 `probe_targets` 死参数

- `agents/collect_agent/asset_verification.py:368` 形参 `probe_targets: list[str]`
- 两个调用处（`:104`、`:135`）**恒传 `[]`**；函数体（`:380`）用 `_probe_targets_for_asset(asset)` 重算，**完全不读该入参**。
- **改法**：删形参 + 删两处实参 `[]`。无行为变化。

### A2. `classify_tls_error` 降为 private

- `osint_ai/collectors/alive_probe.py` 的 `classify_tls_error` 是 public，但生产无外部引用，只被同模块 `_tls_error_from_exception` 调用（其余引用在 tests）。
- **改法**：改名 `_classify_tls_error`，同步更新模块内引用与相关测试。纯整洁，不影响功能。

---

## B 级：dispatcher 死分支 + real_ip 证书/MX 连锁瘦身（删需确认）

### 现状（已核实）

- `osint_ai/dispatcher.py` 的 `dns` / `real_ip` collector 分支（同步 `:85-94`、异步 `:163-175`）**走不到**：`generate_tasks` 不产、`strategies/*.json` 无此类 task、`query_tasks_only` 只放行 fofa/quake/zerozone/hunter。
- `dns_lookup` / `analyze_real_ip` 函数本身**活**——verify 阶段（`asset_verification.py:51/57/58`）直接调用，不经 dispatcher。
- `analyze_real_ip` 的唯一活跃调用方是 verify，且传 `include_live_cert=False, include_mx=False`，不传 `historical_dns` / `cert_sans`。于是 `_cert_san_names`（证书 SAN）、`_mx_records`（MX）**只被死的 dispatcher real_ip 分支触发**。证书 SAN 在探活阶段 pdhttpx `-tls-grab` 已经拿到，属重复。

### 删除清单（证书/MX 部分与 cdn_bypass 无关，可无条件删）

1. `osint_ai/dispatcher.py`：删 `dns`、`real_ip` 两个 collector 分支（同步 + 异步共 4 处）及相关 import（`import_historical_dns`，以及若 `dns_lookup`/`analyze_real_ip` 在 dispatcher 不再被引用则一并清理 import）。
2. `osint_ai/collectors/real_ip.py`：删
   - `_cert_san_names`、`_mx_records`
   - `analyze_real_ip` 形参 `include_live_cert`、`include_mx`、`cert_sans`
   - 函数体中 `san_names` / `mx_records` 相关分支、`reasons`/`tags` 里的「证书 SAN」「MX 辅助」项、`import ssl/subprocess` 等随之无用的 import
3. `agents/collect_agent/asset_verification.py:51-63`：`analyze_real_ip(...)` 调用去掉已删的 `include_live_cert=False, include_mx=False` 实参。
4. 测试：`tests/test_real_ip*` 移除证书/MX 用例；保留「当前 A 记录 + CDN 标记 → 候选 IP 资产」核心覆盖。

### B 级删完后 real_ip 的职责

退化为：基于 `precomputed_dns` / 当前 A 记录 + `is_probable_cdn` 输出候选 IP 资产（tag=CDN/疑似真实 IP、confidence、signal）。这正是 verify 实际在用的部分。

> ⚠️ **`historical_dns` / `import_historical_dns` / `historical_ips` 不在 B 级删除**——它们与下面 D 级的 cdn_bypass 绑定，统一在 D 级决策。

---

## D 级：架构决策点（本方案不动手，待用户拍板）

### 发现：cdn_bypass 在当前架构下恒空

- `cdn_bypass`（`osint_ai/collectors/cdn_bypass.py`）对 CDN/WAF 域名做源站验证，候选 IP 来自 `_candidate_ips` = real_ip 资产的 `historical_ips - current_a_records`。
- 但 verify 调 `analyze_real_ip` **从不传 `historical_dns`** → real_ip 资产 `historical_ips` 恒为空 → `_candidate_ips` 恒空 → cdn_bypass 对每个 edge `if not candidates: continue` → **永远返回 `[]`**。
- 即：cdn_bypass 不是语法死代码，而是**逻辑死功能**——采集链路从未接入历史 DNS 数据源，它永远拿不到带外候选 IP，不可能命中源站。（好在 candidates 为空时不调子进程，不浪费 pdhttpx。）

### 两条路（互斥，请选一）

- **路线 X（删功能，最大精简）**：承认未接入历史 DNS。删除 `cdn_bypass.py` 整个模块、`asset_verification` 里 cdn_bypass 的调用与 `cdn_bypass_assets` 统计、`real_ip` 的 `historical_dns`/`import_historical_dns`/`historical_ips` 逻辑、`httpx_probe.httpx_probe_hostbound`（仅被 cdn_bypass 使用）。探活链路显著变简。
- **路线 Y（激活功能）**：接入历史 DNS 数据源（被动 DNS / 证书透明日志 / 历史解析文件），在 verify 阶段把历史 IP 喂给 `analyze_real_ip(historical_dns=...)`，让 cdn_bypass 真正工作。保留全部相关代码，另立采集源接入任务。

> 我的判断：与「优化删减」目标一致的是 **路线 X**；但 cdn_bypass 是有价值的源站发现能力，若计划接历史 DNS 源则选 Y。**这是产品取舍，需你定，定了我再补具体执行清单。**

---

## 执行顺序与验收

```
第 1 步  A 级（A1 死参数 + A2 降 private）        ← 零风险，先做
第 2 步  B 级（dispatcher 死分支 + real_ip 证书/MX 瘦身）  ← 确认现状后做
第 3 步  D 级决策：路线 X / Y                      ← 用户拍板后再补方案执行
每步后：unittest discover 全量 + compileall；用一份真实 collect 结果核对 report reachability 分层不变
```

### 验收标准

- A/B 级改完：全量测试通过、compileall 通过。
- verify 主链路行为不变：web→httpx_probe、非 web→service_probe、回填消费/可达性分层与改前一致（真实样本对比 confirmed/pending/low 数不变）。
- real_ip 在 verify 输出的候选 IP 资产集合不变（B 级只删 verify 本就不触发的证书/MX/历史路径）。

## 不做 / 出范围

- 不动 verify 的探活分流、回填消费、cdn 字段回填逻辑。
- D 级在用户决策前不删任何 cdn_bypass / historical 相关代码。
- 不引新依赖、不联网、不改可信度判定与超时配置之外的行为。
