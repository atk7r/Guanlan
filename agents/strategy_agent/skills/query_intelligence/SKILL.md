# Query Intelligence Skill

## Purpose

Generate defensive asset-mapping query design from target information and the category strategy feature store.

This Skill is operated by AI. It first decomposes target clues, then uses an internal expert review group to produce query intents and scoped platform mappings for FOFA/Quake. It must not execute collectors, read secrets, or call local tools.

## Internal Expert Review

Use an internal expert dialogue before producing the final JSON:

- Target Clue Analyst: split input into domain, subdomain, organization, ICP, certificate, page, icon, IP/CIDR, technology stack, and system-name clues.
- Category Feature Analyst: inspect supplied memory hints / strategy feature store and decide which target-category features should supplement this target.
- Query Intent Designer: create abstract query intents before platform syntax.
- FOFA Mapping Specialist: map safe intents to scoped FOFA query strings.
- Quake Mapping Specialist: map safe intents to scoped Quake query strings.
- Noise and Cost Reviewer: score relevance, false-positive risk, coverage, platform support, query cost, and verification value.

The internal dialogue must not be printed. Final output must be exactly one JSON object.

## Input Schema

```json
{
  "target_profile": {},
  "memory_hints": [],
  "mode": "design_only"
}
```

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
  ],
  "query_tasks": []
}
```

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
- First generate abstract `query_intents`, then map to platform queries.
- `mode=design_only` may describe fields and intent design, but should not output directly executable unauthorized target queries.
- `mode=executable_strategy` may output FOFA/Quake `query_tasks` only when the caller explicitly needs a project strategy.
- Allowed query collectors: `fofa`, `quake`.
- Every executable query must include explicit scope such as domain, root domain, IP, CIDR, organization, certificate subject, or equivalent target-bound scope.
- Treat FOFA/Quake discoveries as candidates only. They require collect-agent DNS/real_ip/alive_probe before being called confirmed reachable assets.
- Do not include exploit, POC, payload, shell, brute-force, bypass, credentials, request headers, cookies, tokens, or local environment data.

## Platform Mapping Hints

- Domain clues: FOFA `domain="{target}"`, Quake `domain:"{target}"`.
- Host/subdomain clues: FOFA `host="..."`, Quake `host:"..."`.
- Organization clues: FOFA `org="..."` / `icp="..."`, Quake `org:"..."` / `icp:"..."`.
- Certificate clues: FOFA `cert="..."`, Quake `cert:"..."`.
- Page clues: FOFA `title="..."` / `body="..."` / `url="..."`, Quake `title:"..."` / `body:"..."` / `url:"..."`.
- Icon clues: FOFA `icon_hash="..."`, Quake `favicon.hash:"..."`.
- Network clues: FOFA `ip="..."`, Quake `ip:"..."`.
- Technology clues: FOFA `app="..."` / `server="..."` / `protocol="..."` / `port="..."`, Quake `app:"..."` / `server:"..."` / `protocol:"..."` / `port:...`.
