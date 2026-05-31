# Query Intelligence Skill

## Purpose

Generate defensive asset-mapping query design from target information and the category strategy feature store.

This Skill is operated by AI. It first decomposes target clues, then uses an internal expert review group to produce abstract `query_intents`. It is the strategy (intent) generator only; the downstream `query_generation` Skill turns intents into final FOFA/Quake/0.zone/Hunter query strings. It must not execute collectors, read secrets, or call local tools.

## Internal Expert Review

Use an internal expert dialogue before producing the final JSON:

- Target Clue Analyst: split input into domain, subdomain, organization, ICP, certificate, page, icon, IP/CIDR, technology stack, and system-name clues.
- Category Feature Analyst: inspect supplied memory hints / strategy feature store and decide which target-category features should supplement this target.
- Query Intent Designer: create abstract query intents before platform syntax.
- Platform Compatibility Advisor: note which platforms can express each intent as a non-binding `platform_mapping` hint; do not produce final query strings.
- Noise and Cost Reviewer: score relevance, false-positive risk, coverage, platform support, query cost, and verification value.

The internal dialogue must not be printed. Final output must be exactly one JSON object.

## Input Schema

```json
{
  "target_profile": {},
  "memory_hints": [],
  "base_strategy": {},
  "mode": "design_only"
}
```

`base_strategy` is optional. Empty → generate from scratch (flow 1: 无策略). Non-empty → optimize on top of the supplied memory strategy (flow 2: 有策略), keeping its scoped queries as the baseline while rewriting, reweighting, deduplicating, and supplementing.

## Output Schema

```json
{
  "target": "",
  "mode": "design_only",
  "asset_clues": {
    "domains": [],
    "subdomains": [],
    "organizations": [],
    "icp": [],
    "certificates": [],
    "page_keywords": [],
    "icon_hashes": [],
    "networks": [],
    "technology": [],
    "system_keywords": []
  },
  "query_intents": [
    {
      "intent": "",
      "scope": {},
      "signals": [],
      "purpose": "",
      "score": {
        "target_relevance": 0.0,
        "false_positive_risk": 0.0,
        "coverage": 0.0,
        "platform_support": 0.0,
        "query_cost": 0.0,
        "verification_value": 0.0,
        "final": 0.0
      },
      "platform_mapping": []
    }
  ]
}
```

`platform_mapping` is an optional non-binding hint. This Skill does not emit a `query_tasks` array; final executable queries are produced by the `query_generation` Skill.

## Query Intent Types

- `domain_discovery`: domain / host scope.
- `organization_discovery`: organization / ICP / cert subject scope.
- `certificate_discovery`: certificate subject / issuer / SAN clues.
- `page_keyword_discovery`: title / body / path / URL clues.
- `icon_discovery`: favicon / icon hash clues.
- `network_discovery`: IP / CIDR / ASN / region clues.
- `technology_discovery`: app / product / server / protocol / port / header clues.
- `system_name_discovery`: target-type system keywords.

## Constraints

- Output JSON only.
- Use Chinese in `purpose` and explanatory fields.
- Do not output Markdown or code fences.
- Do not expose the internal expert dialogue.
- Generate abstract `query_intents` only; do not emit `query_tasks` or final query strings (the `query_generation` Skill does that downstream).
- `mode=design_only` / `executable_strategy`: generate intents from scratch (flow 1).
- `mode=optimize` requires a non-empty `base_strategy`: optimize and supplement the baseline intents rather than regenerate from scratch (flow 2).
- Allowed platforms for `platform_mapping` hints: `fofa`, `quake`, `zerozone`, `hunter`.
- Every intent must include explicit scope such as domain, root domain, IP, CIDR, organization, certificate subject, or equivalent target-bound scope.
- Treat FOFA/Quake/0.zone/Hunter discoveries as candidates only. They require collect-agent DNS/real_ip/alive_probe before being called confirmed reachable assets.
- Do not include exploit, POC, payload, shell, brute-force, bypass, credentials, request headers, cookies, tokens, or local environment data.

## Self-check

After producing the JSON, call the strategy-agent MCP tool `validate_query_intents` with `{"query_intents": <output>}`. If it returns `valid=false`, fix per `errors` (e.g. every intent must carry a non-empty target-bound `scope`, score dimensions must be in [0,1]) and regenerate before handing intents to `query_generation`.

## Platform Mapping Hints

These are non-binding hints for the `platform_mapping` field only. Final query strings are produced by the `query_generation` Skill, not here.

- Domain clues: FOFA `domain="{target}"`, Quake `domain:"{target}"`.
- Host/subdomain clues: FOFA `host="..."`, Quake `host:"..."`.
- Organization clues: FOFA `org="..."` / `icp="..."`, Quake `org:"..."` / `icp:"..."`.
- Certificate clues: FOFA `cert="..."`, Quake `cert:"..."`.
- Page clues: FOFA `title="..."` / `body="..."` / `url="..."`, Quake `title:"..."` / `body:"..."` / `url:"..."`.
- Icon clues: FOFA `icon_hash="..."`, Quake `favicon.hash:"..."`.
- Network clues: FOFA `ip="..."`, Quake `ip:"..."`.
- Technology clues: FOFA `app="..."` / `server="..."` / `protocol="..."` / `port="..."`, Quake `app:"..."` / `server:"..."` / `protocol:"..."` / `port:...`.
