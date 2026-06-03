# Query Generation Skill

## Purpose

Generate platform-specific FOFA / Quake / 0.zone / Hunter query strings from query intents and the authorized target scope. FOFA and Quake are the primary mapping sources; Hunter is a dynamic domestic mapping supplement when configured; 0.zone is an organization-association / attack-surface intelligence source and must receive its own query design instead of a mechanical FOFA/Quake translation. This Skill is the authoritative query producer; the deterministic code `query_builder` is only a fallback and a field whitelist for syntax linting.

This Skill is operated by AI. It must not execute collectors, read secrets, or call local tools.

## Internal Expert Review

Use an internal expert dialogue before producing the final JSON:

- Scope Guard: ensure every query is bound to the authorized target scope.
- FOFA Syntax Specialist: write FOFA dialect with full syntax.
- Quake Syntax Specialist: write Quake dialect with full syntax.
- 0.zone Syntax Specialist: write organization-associated / attack-surface 0.zone queries using root domain, organization name, aliases, ICP/company fields, certificate details, and high-value system keywords.
- Hunter Syntax Specialist: write 奇安信鹰图 Hunter (`hunter.qianxin.com`) dialect with full syntax.
- Syntax Validator: check balanced quotes/parentheses, valid field names and operators per platform, and deduplicate.

The internal dialogue must not be printed. Final output must be exactly one JSON object.

## Input Schema

```json
{
  "target": "",
  "scope": { "domain": "", "ip": "", "cidr": "", "org": "", "icp": "", "cert": "" },
  "query_intents": [],
  "platforms": ["fofa", "quake", "zerozone", "hunter"]
}
```

`query_intents` come from the `query_intelligence` Skill (abstract intent + signals + platform_mapping hints). This Skill turns them into final, executable, scoped query strings per requested platform. Do not force all platforms to share the same query shape: FOFA/Quake/Hunter map asset-search intents; 0.zone maps organization-association and attack-surface clue intents.

## Output Schema

```json
{
  "target": "",
  "query_tasks": [
    { "collector": "fofa", "query": "", "size": 100, "priority": "high", "intent": "", "purpose": "" }
  ]
}
```

## Platform Syntax

- FOFA: `field="value"`; combine with `&&` / `||`; group with `()`; operators `=`, `!=`, `=~` (regex), `*=`; time `after="YYYY-MM-DD"` / `before="YYYY-MM-DD"`; fields include `domain`, `host`, `title`, `body`, `cert`, `icp`, `org`, `app`, `server`, `protocol`, `port`, `icon_hash`, `ip`, `is_domain`.
- Quake: `field:"value"`; combine with `AND` / `OR`; group with `()`; `port:443` without quotes; fields include `domain`, `host`, `title`, `body`, `cert`, `app`, `server`, `response`, `ip`, `port`, `favicon.hash`, `org`, `icp`.
- 0.zone: `field==value`; combine with `&&` / `||`; domain as a bare value; fields include `title`, `port`, `service`, `country`, `ssl_info.detail`, `html_banner`, `banner`, `ip`, `server_name`, `component`, `app_name`, `icon_md5_base64.md5`, `url`, `res_header`, `company`, `beian`.
- Hunter: website syntax, with query later Base64 URL encoded by collector; fields include `domain`, `ip`, `ip.port`, `protocol`, `web.title`, `web.body`, `url`, `cert`, `banner`, `header`, `header.server`, `product.name`, `as_org`, `icp`.

## Constraints

- Output JSON only. Do not output Markdown or code fences.
- Allowed collectors: `fofa`, `quake`, `zerozone`, `hunter`.
- Preferred execution shape: run 0.zone / FOFA / Quake as independent first-pass sources, merge and deduplicate their candidate assets, then run Hunter when configured as a domestic supplement.
- Every query MUST include explicit target-bound scope (domain / root domain / ip / cidr / organization / certificate subject). Reject any unscoped query.
- 0.zone queries should emphasize organization association: root domain, organization official name, aliases, ICP/company/beian clues, certificate subject/SAN clues, email domain, and high-value entry keywords. Bare root-domain or organization-name 0.zone queries are acceptable when they are the target-bound scope.
- Use the full expressive power of each platform, but keep every query scoped, safe, and de-duplicated.
- Do not include `dns`, `real_ip`, or `alive_probe`; collect-agent runs those after collection.
- Ensure balanced quotes and parentheses; use only valid field names and operators per platform.
- Clamp every `size` to 100 or less.
- Use Chinese in `purpose` and rationale fields.
- Treat FOFA/Quake/0.zone/Hunter discoveries as candidates only; collect-agent must later run DNS, real_ip, and alive_probe before any asset is called confirmed reachable.
- Do not include forbidden fields: `command`, `shell`, `headers`, `token`, `api_key`, `key`, `cookie`, `cookies`, `env`, `password`, `secret`, `authorization`, `x-quaketoken`, `x-quake-token`. Do not generate exploit, POC, payload, shell, brute-force, or bypass guidance.

## Self-check

After producing `query_tasks`, validate them before saving or collecting: the strategy-agent `validate_strategy_object` / collect-agent `validate_strategy` path runs a deterministic query linter (balanced quotes/parentheses, per-platform field whitelist, target-bound scope, size ≤ 100) and rejects tasks that fail. If validation reports errors, fix the offending query strings and regenerate — do not hand unvalidated queries to collection.
