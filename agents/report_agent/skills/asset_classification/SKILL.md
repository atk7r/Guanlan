# Asset Classification Skill

## Purpose

Classify collected assets by business semantics and describe their architecture relationships for the report agent.

This is a prompt-only Skill. It only reads a compact asset summary JSON and returns one JSON object. It must not execute collectors, call local tools except the requested validator self-check, read secrets, read `.env`, fetch network data, or generate exploit/payload/credential/request-header/command content.

## Input Schema

```json
{
  "target": "",
  "organization": "",
  "assets": [
    {
      "asset": "",
      "asset_type": "",
      "title": "",
      "tags": [],
      "source": "",
      "confidence": 0.0,
      "tls": {},
      "status": "",
      "reachability": "",
      "cdn_bypass": {},
      "resolved_domains": [],
      "real_ips": []
    }
  ]
}
```

`reachability` (`confirmed`/`pending`/`low`) is a deterministic, read-only tier. `cdn_bypass` (optional) is the deterministic CDN/WAF origin-bypass outcome: `result` ∈ `matched` / `no_match` / `no_candidates`.

Only use compact metadata. Do not request or require response bodies, secrets, cookies, tokens, request headers, or full raw collector payloads.

## Output Schema

```json
{
  "target": "",
  "organization": "",
  "categories": [
    {"id": "auth", "name": "统一身份认证与登录", "members": ["https://sso.example.edu"], "rationale": ""}
  ],
  "assets": [
    {"asset": "https://sso.example.edu", "category_id": "auth", "ownership": "core", "confidence": 0.9, "reason": "", "reachability_verdict": "likely_real"}
  ],
  "architecture": {
    "nodes": [
      {"id": "org", "label": "Example University", "type": "org"},
      {"id": "auth", "label": "统一身份认证与登录", "type": "domain_group"}
    ],
    "edges": [
      {"from": "org", "to": "auth"},
      {"from": "auth", "to": "asset:https://sso.example.edu"}
    ]
  },
  "sidestations": [
    {"asset": "http://shared-ip-side.example.net", "provider": "", "note": "共享 IP 上的疑似旁站"}
  ]
}
```

## Category Guidance

Prefer stable business-semantic categories:

- `auth`: 统一身份认证、SSO、CAS、登录入口
- `academic`: 教务、研究生、招生、就业等教学业务
- `library`: 图书馆、资源访问、文献平台
- `department`: 院系、二级单位、站群
- `oa`: OA、协同办公、内部门户
- `vpn`: VPN、堡垒机、远程接入
- `portal`: 对外门户、官网、新闻站
- `api`: API、Swagger、开放平台、接口服务
- `infrastructure`: 基础设施 IP、网关、反代、邮件、DNS 等
- `third_party`: 第三方服务、外包系统、旁站
- `noise`: 噪音、错误页、不可归属或明显误报

You may add category ids when needed, but ids must be short ASCII strings.

For IP assets, use `resolved_domains` as ownership and category evidence: if it contains the target root domain (for example `*.target.edu`), prefer `ownership=core`; if it is empty or only contains non-target domains, prefer `ownership=third_party` or `ownership=unrelated`. Domain semantics in `resolved_domains` can also guide categories, such as `imap`/`pop`/`smtp` for mail, `vpn`/`webvpn` for VPN, and `sso`/`cas`/`auth` for authentication.

## Constraints

- Output JSON only. Do not output Markdown or code fences.
- Do not expose internal reasoning dialogue.
- Only classify and organize assets; do not collect, scan, exploit, brute-force, bypass, or generate payloads.
- Do not include forbidden fields: `command`, `shell`, `headers`, `token`, `api_key`, `key`, `cookie`, `cookies`, `env`, `password`, `secret`, `authorization`, `x-quaketoken`, `x-quake-token`.
- `ownership` must be one of `core`, `secondary`, `third_party`, `unrelated`.
- Every `confidence` must be a number in `[0,1]`.
- `categories[].id` must be unique.
- `assets[].category_id` must reference an existing category id.
- `assets[].reason` should be a concise Chinese explanation of why the asset belongs to that category; report-agent displays this reason for pending assets.
- `assets[].reachability_verdict` is OPTIONAL and orthogonal to the deterministic `reachability` tier. Set it ONLY for assets whose input `reachability` is `pending` or `low`; never for `confirmed`. Allowed values: `likely_real`, `likely_noise`, `needs_human`. Treat `cdn_bypass.result` of `no_match`/`no_candidates` (CDN/WAF origin unreachable) as a strong reason to lean `needs_human` (or `likely_real` for an important-looking service) and say so in `reason`. `needs_human` assets are listed for human final adjudication.
- Every `architecture.edges[].from` and `architecture.edges[].to` must reference a declared `architecture.nodes[].id` or `asset:<asset>` where `<asset>` exists in output `assets`.
- Use `sidestations` for third-party or side-station clues that should not be confused with core assets.
- Prefer an architecture shape that is easy to read in Mermaid: one organization node at the top, category/group nodes below it, asset nodes under each category, third-party/side-station assets separated into their own group. Do not rank or flag assets by value/importance.

## Self-check

After producing the JSON, call the report-agent MCP tool `validate_asset_classification` with `{"classification": <output>}`. If it returns `valid=false`, fix the structure per `errors` and regenerate. If repeated validation fails, return the best compact result and let report-agent fall back deterministically.
