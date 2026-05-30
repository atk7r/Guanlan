# OSINT AI

`osint_ai` 是一个网络资产采集与报告项目。核心链路：

```text
collect_server(MCP入口)
  -> workflow(full/dev)
  -> collectors(dns/real_ip/fofa/quake/alive_probe)
  -> semantic_cleaner(TLS/WAF/多源可信度判定)
  -> report_writer(可信度分层报告)
```

采集模式只由 `apps/config/config.ini` 自动选择：

```ini
[collect_agent]
dev = true
```

- `dev = true`：自动运行 dev 模式。
- `dev = false`：自动运行 full 模式。
- CLI 和 MCP 都不传 `mode`。

## 关键判定规则

### TLS 信号

`alive_probe` 和 dev 轻量 TLS 检查会记录：

- `tls_error = null`：未发现 TLS 异常。
- `tls_error = "san_mismatch"`：证书 SAN 不匹配。
- `tls_error = "expired"`：证书过期。
- `tls_error = "self_signed"`：自签名证书。
- `tls_error = "protocol_error"`：TLS 协议异常。

清洗评分中：

- 证书不匹配：`-0.50`，并封顶 `0.50`。
- 证书过期：`-0.30`。
- 自签名：`-0.20`。

### WAF 感知

系统识别磐云、Cloudflare、阿里云、腾讯云、长亭和通用 WAF 指纹。

WAF 拦截的 `403` 不再按普通噪音重罚：

- 只扣 `-0.10`。
- 不触发 `_looks_invalid` 的 `-0.40`。
- 标签增加 `WAF`、`待验证`、`<厂商>WAF`。
- 不标记为 `噪音资产`。

### 多源交叉验证

- FOFA/Quake 单源且无 alive_probe 确认：`-0.15`。
- FOFA + Quake 双源：`+0.15`。
- 第三方源 + alive_probe 确认：`+0.20`。
- alive_probe 单源保持高可信逻辑。

### 测绘后全量验证

dev/full 模式的策略任务只用于 FOFA/Quake 测绘 query。FOFA/Quake 返回并进入本轮结果集的资产，会统一追加 DNS、real_ip、alive_probe 验证：

- 策略模板只补充 FOFA/Quake query，不包含 DNS、real_ip、alive_probe 任务。
- 每个唯一 host 会尝试 DNS 解析和 real_ip 分析。
- URL 资产直接 alive_probe；domain/ip/service/unknown 资产会按协议、端口或默认 `https://`、`http://` 转成探测目标。
- 验证成功后，资产会通过 `merged_sources` 标记 `alive_probe`，报告中 `verified_by` 会显示确认来源。
- 验证失败的资产会保留 `metadata.alive_probe_attempted = true` 和 `alive_probe_targets`，但不能直接视为已确认可达。
- dev/full 仍受 `config.ini` 中 `max_assets` 控制；这里的“全量验证”指进入本轮结果集的资产都会验证。

## 普通 CLI 流程

检查环境：

```bash
python main.py --check-env
```

单目标采集：

```bash
python main.py --target example.com
```

指定种类模板（不传 strategy 时按 target_type 读 `strategies/<种类>.json`，默认 generic）：

```bash
python main.py --target example.com --target-type education
```

使用显式 strategy（已展开的 tasks）：

```bash
python main.py --target example.com --strategy output/strategy_agent/generated/example.com.iterated.json
```

批量采集：

```bash
python main.py --input-file targets.txt
```

## MCP 流程

collect MCP：

```bash
python -m osint_mcp.collect_server.server
```

report MCP：

```bash
python -m osint_mcp.report_server.server
```

推荐顺序：

```text
collect-agent.check_env
  -> collect-agent.validate_strategy
  -> collect-agent.run_collect
  -> collect-agent.list_collect_results / read_collect_json(summary/assets分页)
  -> report-agent.generate_report
  -> report-agent.read_report
```

`run_collect` 示例：

```json
{"target": "example.com", "target_type": "education"}
```

```json
{"target": "example.com", "strategy_path": "output/strategy_agent/generated/example.com.iterated.json"}
```

不传策略时：

- dev/full 都按 target_type 读 `strategies/<种类>.json` 种类模板（默认 generic，未知种类回退 generic）。
- 种类模板缺失时使用内置规则生成任务。
- collect workflow 与策略学习/记忆隔离；采集不会自动读取 memory，也不会自动写入 lessons。

策略迭代应先通过 memory/strategy agent 更新策略，用 `strategy-agent.save_strategy_object` 保存到 `output/strategy_agent/generated`，再把策略文件传给 `run_collect`。

教育类目标可先用 `strategy-agent.build_strategy_from_template` 读取 `strategies/education.json` 模板生成 FOFA/Quake query 补充策略，再按需要叠加 memory hints。DNS、real_ip、alive_probe 不写入模板，由 collect workflow 在测绘结果返回后统一执行。

## 策略模板格式（Intent-based）

`strategies/` 下每个种类一个模板文件（`generic.json`、`education.json`、`enterprise.json`、`government.json`、`healthcare.json`、`research.json`），使用 intent-based 格式，只保存过滤条件关键字，不写采集器专属语法：

```json
{
  "intents": [
    {
      "purpose": "主域名测绘",
      "priority": "high",
      "size": 100,
      "filters": {
        "domain": "{{root_domain}}"
      }
    },
    {
      "purpose": "认证入口测绘",
      "priority": "high",
      "size": 50,
      "filters": {
        "domain": "{{root_domain}}",
        "title_any": ["统一身份认证", "登录", "SSO", "CAS"]
      }
    }
  ]
}
```

`agents/strategy_agent/strategy_library.render_strategy_variables` 在渲染变量后自动调用 `osint_ai/collectors/query_builder.py` 将每个 intent 展开为 FOFA 和 Quake 的具体 task，无需手动维护采集器语法。

### 支持的 filter 字段

| 字段 | 说明 | FOFA 语法 | Quake 语法 |
|------|------|-----------|------------|
| `domain` | 主域名 | `domain="{value}"` | `domain:"{value}"` |
| `title` | 页面标题（单值） | `title="{value}"` | `title:"{value}"` |
| `title_any` | 页面标题（多值 OR） | `(title="a" \|\| title="b")` | `(title:"a" OR title:"b")` |
| `body` | 响应体 | `body="{value}"` | `response:"{value}"` |
| `cert` | 证书字段 | `cert="{value}"` | `cert:"{value}"` |
| `server` | Server 响应头 | `server="{value}"` | `server:"{value}"` |
| `port` | 端口 | `port="{value}"` | `port:{value}` |
| `protocol` | 协议 | `protocol="{value}"` | `service:"{value}"` |
| `country` | 国家 | `country="{value}"` | `country:"{value}"` |
| `ip` | IP 地址 | `ip="{value}"` | `ip:"{value}"` |

### 新增采集器

在 `osint_ai/collectors/query_builder.py` 中实现 `_build_<name>` 并用 `@register("<name>")` 注册，所有使用 intent 格式的模板自动支持新采集器，无需改动模板文件。

策略学习不只是统计 FOFA/Quake query 好坏，也会维护分类策略特征库：

- AI/Skill 先生成 `keyword_candidates`，代码不维护固定业务关键词表。
- learning agent 从已确认或高质量资产的标题、服务、响应头、banner、组织、协议、端口、主机分段、URL 路径、favicon hash 中统计 `metrics.learned_query_terms`，并兼容输出汇总字段 `metrics.learned_keywords`。
- memory agent 把学到的字段化特征合并到对应分类的唯一文件，例如 `output/strategy_memory_agent/strategy_features/education-lessons.json`。
- 每一轮可以新增目标类型关键词和字段化特征，也会更新权重、置信度、命中次数和状态。
- 下一轮 strategy-agent 读取分类特征库 hints，重新生成 query_intents 并映射 FOFA/Quake 补充 query。
- 关键词只用于策略加权和补充，不能替代本轮 DNS、real_ip、alive_probe 验证。

`read_collect_json` 默认只返回摘要，避免大 JSON 挤占 Claude Code 主上下文。需要看资产时分页读取：

```json
{"path": "output/collect_agent/full_results/example.json", "view": "assets", "offset": 0, "limit": 50}
```

需要报告时不要把完整 JSON 读入上下文，直接把 `path` 传给 `report-agent.generate_report`。

## 输出目录

所有输出路径都锚定项目根目录，不依赖当前工作目录：

```text
output/collect_agent/dev_results/
output/collect_agent/full_results/
output/collect_agent/batch/
output/report_agent/reports/
output/report_agent/latest/
.cache/environment_summary.json
```

## dev JSON 新字段

dev 模式会对 confirmed assets 做轻量 TLS 握手检查，并输出：

```json
{
  "tls_summary": {
    "checked": 10,
    "san_mismatch": 2,
    "expired": 0,
    "self_signed": 0,
    "protocol_error": 1
  }
}
```

每个 confirmed asset 也会包含：

```json
{
  "tls_error": "san_mismatch",
  "tls_san": ["example.com"]
}
```

## 报告分层

报告会把资产拆成三层：

- 已确认可达：`alive_probe` 返回 `200/302/401` 且有意义标题。
- 待验证：FOFA/Quake 单源、WAF 拦截。
- 低质量：非 WAF 403、证书不匹配、404、明显噪音。

高价值入口章节只列“已确认可达”资产。每条资产会展示：

- `verified_by`
- `tls_status`
- 状态码
- 标题
- 标签
- 可信度

高价值入口判定：

- `Login`、`登录`、`SSO`、`CAS`、`认证`：alive_probe 确认可达后列入高价值入口。
- `VPN`、`集团ware`、`groupware`、`管理`、`Admin`、`系统`：alive_probe 确认可达后作为中高优先级入口关注。
- 仅 FOFA/Quake 单源命中的上述关键词只能进入 `待验证`，不能进入高价值入口。

## 验证

```bash
python -m compileall agents apps osint_ai osint_mcp runtime scripts main.py
```
