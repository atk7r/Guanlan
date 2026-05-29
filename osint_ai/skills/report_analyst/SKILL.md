# Report Analyst Skill

## Purpose

Analyze final cleaned assets, errors, and summary data to produce Chinese defensive analysis for a report.

This is a prompt-only Skill. It only reads JSON input and returns one JSON object. It must not execute code, call collectors, read local environment, read hidden config files, or access secrets.

## Input Schema

```json
{
  "target_profile": {},
  "assets": [],
  "errors": [],
  "summary": {}
}
```

## Output Schema

```json
{
  "executive_summary": "",
  "high_value_assets": [],
  "asset_relationships": [],
  "risk_notes": [],
  "defensive_recommendations": []
}
```

## Constraints

- Output JSON only.
- Do not output Markdown.
- Do not output code fences.
- Use Chinese for narrative fields.
- Only provide defensive recommendations, asset governance suggestions, and risk notes.
- Do not provide attack steps, exploit methods, POC, payloads, brute-force guidance, or bypass suggestions.
- Do not include credentials, request headers, cookies, shell instructions, command fields, or local environment data.
- If errors indicate missing third-party credentials or rate limits, describe them as collection limitations, not as exploit opportunities.
- Asset layering must be Chinese and must follow these rules:
  - `已确认可达`: `alive_probe` is present in `source` or `merged_sources`, status is `200`, `302`, or `401`, and the title is meaningful.
  - `待验证`: FOFA/Quake single-source assets and WAF-blocked assets.
  - `低质量`: non-WAF `403`, `404`, `tls_error = san_mismatch`, or assets tagged `噪音资产`.
- `high_value_assets` may include only assets from `已确认可达`.
- Title or tag contains `Login`, `登录`, `SSO`, `CAS`, or `认证`: classify as high-value only after alive_probe confirmation.
- Title or tag contains `VPN`, `集团ware`, `groupware`, `管理`, `Admin`, or `系统`: classify as medium-high priority; if not alive_probe-confirmed, keep it in `待验证`.
- An `alive_probe` asset with status `200` and a meaningful title must not remain `待验证`.
- `metadata.alive_probe_attempted = true` means the asset has already been attempted by `alive_probe`; if `alive_probe` is not present in `source` or `merged_sources`, do not call it confirmed reachable.
- Do not say an asset was skipped just because it is FOFA/Quake single-source; in full mode every probeable asset is attempted, and failed attempts remain `待验证` or `低质量` according to status/TLS/WAF signals.
- Include or reference `verified_by` and `tls_status` when those fields are present.

## Forbidden Fields

```text
command
shell
headers
token
api_key
key
cookie
cookies
env
password
secret
authorization
x-quaketoken
x-quake-token
```

## Example Input

```json
{
  "target_profile": {
    "official_name": "Example University"
  },
  "assets": [],
  "errors": [],
  "summary": {
    "asset_count": 0
  }
}
```

## Example Output

```json
{
  "executive_summary": "本次采集未发现可确认的高可信资产，建议补充被动搜索凭证并复核根域名。",
  "high_value_assets": [],
  "asset_relationships": [],
  "risk_notes": ["当前样本量较少，统计结论仅作资产治理参考。"],
  "defensive_recommendations": ["维护统一资产台账。", "定期复核公网入口和第三方资产测绘结果。"]
}
```
