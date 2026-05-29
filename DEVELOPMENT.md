# Development Notes

本文档描述当前实现状态。代码链路：

```text
MCP/CLI
  -> collect workflow
  -> collectors
  -> semantic_cleaner
  -> report_writer
```

## 模式选择

采集模式只由 `apps/config/config.ini` 控制：

```ini
[collect_agent]
dev = true
```

- `true`：进入 `agents/collect_agent/dev/workflow_dev.py`
- `false`：进入 `agents/collect_agent/full/workflow_full.py`
- CLI/MCP 不暴露 `mode` 参数。

## 路径规则

任何输出路径必须锚定项目根目录，禁止使用 CWD 相对路径写输出。

已锚定：

- `agents/collect_agent/full/workflow_full.py`
- `agents/collect_agent/dev/workflow_dev.py`
- `agents/collect_agent/input/batch_loader.py`
- `agents/report_agent/report_writer.py`
- `runtime/config.py`

禁止新增：

```python
Path("output")
Path("strategies")
Path(".cache")
```

应使用模块内 `PROJECT_ROOT` 或 `runtime.config.OUTPUT_DIR`。

## TLS 信号

`osint_ai/schemas.py` 的 `Asset` 包含：

```python
tls_error: None | "san_mismatch" | "expired" | "self_signed" | "protocol_error"
```

`osint_ai/collectors/alive_probe.py`：

- 验证 TLS 失败时分类错误。
- 使用 `verify=False` fallback 后仍保留 `tls_error`。
- dev 模式可调用 `inspect_tls_certificate()` 做轻量握手。

## WAF 感知

`osint_ai/ai/semantic_cleaner.py` 包含 `WAF_FINGERPRINTS`：

- 磐云：`X-Panyun-*`
- Cloudflare：`cf-ray`、`cloudflare`
- 阿里云：`X-WAF-*`、`yundun`
- 腾讯云：`stgw`、`Tencent-WAF`
- 长亭：`SafeLine`、`chaitin`
- 通用 body：`云防护`、`WAF`、`bot detection`、`challenge`

WAF 资产规则：

- 403 只扣 `-0.10`。
- 不触发 `_looks_invalid` 重罚。
- 标签增加 `WAF`、`待验证`、`<厂商>WAF`。
- score 低于 0.40 也不标 `噪音资产`。

## 多源可信度

评分规则：

- FOFA/Quake 单源：`-0.15`
- FOFA + Quake 双源：`+0.15`
- 第三方源 + alive_probe：`+0.20`
- alive_probe 单源保持高分逻辑

## Query Builder（intent → 采集器语法）

`osint_ai/collectors/query_builder.py` 把策略模板中的抽象 filter 转换为采集器专属 query 语法，解耦策略描述与平台语法。

核心函数：

```python
build_query(collector: str, filters: dict) -> str
expand_intent(intent: dict, collectors: list | None) -> list[dict]
expand_intents(intents: list, collectors: list | None) -> list[dict]
```

注册新采集器：

```python
@register("hunter")
def _build_hunter(filters: dict) -> str:
    return " && ".join(_hunter_field(k, v) for k, v in filters.items())
```

新增 filter 字段：在 `_fofa_field` 和 `_quake_field` 中各加一个 `if key == "新字段"` 分支即可。

`strategy_library.render_strategy_variables` 在变量替换后自动调用 `expand_intents`，将 `intents` 展开为 `tasks`，兼容旧的纯 `tasks` 格式。

## 测绘后全量验证

dev/full 的 strategy 任务只包含 FOFA/Quake query。FOFA/Quake 返回并进入本轮结果集的资产，会统一追加 DNS、real_ip、alive_probe 验证：

- URL 资产直接探测。
- domain/ip/service/unknown 资产按协议、端口或默认 `https://`、`http://` 转成探测目标。
- 每个唯一 host 会尝试 DNS 解析和 real_ip 分析。
- 二次验证结果与原资产一起进入 `clean_assets()`，通过 `merged_sources` 保留 `alive_probe` 来源。
- 已尝试验证但失败的原始资产会保留 `metadata.alive_probe_attempted = true` 和 `alive_probe_targets`。
- 未被 alive_probe 证实的资产仍然是 `待验证`，不能手动说成“已确认可达”。

策略模板和 reviewed strategy 不应包含 `dns`、`real_ip`、`alive_probe` 任务。这些验证步骤由 collect workflow 后置执行。

## dev TLS 输出

`agents/collect_agent/dev/workflow_dev.py` 会输出：

- 顶层 `tls_summary`
- 每个 confirmed asset 的 `tls_error`
- 每个 confirmed asset 的 `tls_san`

## 报告分层

`osint_ai/ai/report_writer.py` 将资产分为：

- 已确认可达
- 待验证
- 低质量

高价值入口只从“已确认可达”中筛选。

报告层级判断必须读取 `merged_sources`。如果合并后的资产包含 `alive_probe`，且状态码为 `200/302/401`、标题有意义，应进入“已确认可达”，不能停留在“待验证”。

高价值入口规则：

- `Login`、`登录`、`SSO`、`CAS`、`认证`：alive_probe 确认后列为高价值入口。
- `VPN`、`集团ware`、`groupware`、`管理`、`Admin`、`系统`：alive_probe 确认后作为中高优先级入口。
- 单源 FOFA/Quake 即使命中关键词，也只能列为“待验证”。

表格新增：

- `verified_by`
- `tls_status`

## 最小验证

```bash
python -m compileall osint_ai agents apps osint_mcp runtime scripts main.py
```

从非项目目录启动时，也必须写入项目根目录下的 `output/`。
