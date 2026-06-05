# CDN 统一 — 实现交接（已完成 + 剩余详细步骤）

> 配套 `plan-cdn-unify.md`（设计）。本文记录实现进度与剩余精确步骤（带代码），供接手直接完成。
> 路线：独立 cdncheck 二进制，探活前对所有资产统一判 CDN，与 httpx `-cdn` 同源；cdncheck 缺失则回退 `dns.is_probable_cdn` 手写表（手写表保留作兜底，本批不删）。

---

## 一、已完成（已 grep 验证生效）

1. **`osint_ai/collectors/cdncheck.py`（新建）**
   - `resolve_cdncheck_bin()` / `cdncheck_available()`：`CDNCHECK_PATH` 优先，默认 `cdncheck`。
   - `classify_cdn(ips, timeout=None) -> Optional[dict]`：批量喂 `cdncheck -json -silent`，解析 `{ip: {cdn, waf, cloud, provider}}`。
   - 语义关键：**缺失/调用失败返回 `None`**（与「跑了但无命中」的 `{}` 区分），让调用方决定是否回退手写表。
   - 防御解析 `_parse_record`：ip 取 `input/ip/host`，provider 取 `cdn_name/waf_name/cloud_name/provider`。

2. **`osint_ai/collectors/real_ip.py`**
   - `analyze_real_ip(..., cdn_override: bool | None = None)`：`cdn_override` 非 None 直接作 `probable_cdn`；为 None 回退 `is_probable_cdn(cnames, a_records)`。其余逻辑不变。

3. **`agents/collect_agent/asset_verification.py`**
   - 新增 `from osint_ai.collectors.cdncheck import classify_cdn`。
   - `_verify_one_host` 拆为三段（已删原函数，无测试引用）：
     - `_resolve_host(host)` → `(host, is_ip, dns_assets, ips)`，只做 DNS。
     - `_build_cdn_index(resolved, settings)` → `{host: bool}`：汇总所有 IP 一次性 `classify_cdn`；返回 None 或某 host 无 IP 时不入表 → 回退手写。
     - `_apply_cdn_to_dns(dns_assets, is_cdn)`：cdncheck 可用时校正 dns 资产的 `probable_cdn` + `cdn` tag。
     - `_host_results_from_resolved(resolved, cdn_index, settings)`：real_ip 纯计算 + 回填，返回 `_accumulate_host_results` 所需三元组。
   - `verify_assets_sync/async` 入口改为：**DNS 并发 → 批量 cdncheck → real_ip 计算**（`_accumulate_host_results` 未变，summary 计数/顺序保持）。

---

## 二、剩余步骤（带代码）

### 步骤 1：`runtime/system_detect.py`（未生效，必做）

import（与 hunter 并列）：
```python
from osint_ai.collectors.cdncheck import cdncheck_available
```
`detect_environment` 的 summary dict，在 `httpx_cli_available` 行后加：
```python
        "cdncheck_cli_available": cdncheck_available(),
```

### 步骤 2：`runtime/runtime_validate.py`（cdncheck 缺失 → warning，非 fatal）

在 `httpx_cli_available` 的 fatal 判断之后加（变量名沿用该函数里的 `warnings`）：
```python
    if not bool(summary.get("cdncheck_cli_available")):
        warnings.append(
            "cdncheck 未安装，CDN 判断回退确定性手写规则（覆盖面较窄）；"
            "建议安装 ProjectDiscovery cdncheck 并配置 CDNCHECK_PATH 或加入 PATH"
        )
```
> 与 pdhttpx 区别：pdhttpx 缺失是 **fatal**（web 探活不可用），cdncheck 缺失只 **warning**（有手写表兜底）。

### 步骤 3：`tests/test_cdncheck.py`（新建）

```python
"""cdncheck 封装单测：mock 子进程，覆盖命中/降级/坏 JSON。"""

import unittest
from unittest.mock import MagicMock, patch

from osint_ai.collectors import cdncheck


class ClassifyCdnTests(unittest.TestCase):
    @patch("osint_ai.collectors.cdncheck.cdncheck_available", return_value=True)
    @patch("osint_ai.collectors.cdncheck.subprocess.run")
    def test_cdn_hit(self, mock_run, _avail):
        mock_run.return_value = MagicMock(stdout='{"ip":"1.1.1.1","cdn":true,"cdn_name":"cloudflare"}\n')
        out = cdncheck.classify_cdn(["1.1.1.1"])
        self.assertIsNotNone(out)
        self.assertTrue(out["1.1.1.1"]["cdn"])
        self.assertEqual(out["1.1.1.1"]["provider"], "cloudflare")

    @patch("osint_ai.collectors.cdncheck.cdncheck_available", return_value=False)
    def test_missing_binary_returns_none(self, _avail):
        # 缺失返回 None（区别于空 dict），调用方据此回退手写表
        self.assertIsNone(cdncheck.classify_cdn(["1.1.1.1"]))

    @patch("osint_ai.collectors.cdncheck.cdncheck_available", return_value=True)
    @patch("osint_ai.collectors.cdncheck.subprocess.run")
    def test_bad_json_skipped(self, mock_run, _avail):
        mock_run.return_value = MagicMock(stdout='garbage\n{"ip":"2.2.2.2","cdn":false}\n')
        out = cdncheck.classify_cdn(["2.2.2.2"])
        self.assertFalse(out["2.2.2.2"]["cdn"])

    def test_empty_input_returns_empty(self):
        self.assertEqual(cdncheck.classify_cdn([]), {})


if __name__ == "__main__":
    unittest.main()
```

### 步骤 4：`help.md`（新增 §2.2 cdncheck）

要点：cdncheck 是什么（httpx `-cdn` 背后的独立 CLI、判 IP 是否 CDN/WAF/Cloud）；安装 `go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest` 或 releases；`CDNCHECK_PATH` 指向或放 PATH；**缺失降级回退手写规则，非必装**（区别于 pdhttpx 必装）；`check_env` 看 `cdncheck_cli_available`。

### 步骤 5：验证

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
.venv\Scripts\python.exe -m compileall agents osint_ai runtime -q
```
- 降级路径：未配 `CDNCHECK_PATH` 且 PATH 无 cdncheck 时，`classify_cdn` 返回 None → real_ip 回退手写表，**reachability 分层应与改前一致**（用真实样本 `assets_for_report` 对比 confirmed/pending/low）。
- summary 计数：`verification_summary.dns_targets`/`real_ip_targets` 不变。

### 步骤 6：收尾

- HANDOFF 加「CDN 判断统一（cdncheck）」最新完成段。
- 提交（中文 message + Co-Authored-By）。

---

## 三、必查风险

1. **cdncheck 真实输出字段**：用安装的版本核对 —— `echo 1.1.1.1 | cdncheck -json`，确认字段名是否为 `ip`/`cdn`/`cdn_name`。若不同，调整 `_parse_record`（已写成多字段兜底，但要实测）。
2. **cdncheck 是否输出非命中 IP**：本实现假设「输出里没有的 IP = 非 CDN」。若某版本默认只输出命中项，逻辑仍成立（`_build_cdn_index` 用 `cdn_map.get(ip,{}).get("cdn")`，缺失即 False）。
3. **IP 资产**：`_resolve_host` 对 IP host 返回 `ips=[host]`，所以纯 IP 资产也会进 cdncheck，覆盖面完整。
4. **httpx `-cdn` 保留**：不关闭，web 资产探活时仍即时判（同源 cdncheck），与前置全量判互补。
