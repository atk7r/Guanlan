# Query Intelligence Skill

## Purpose

Generate defensive asset-mapping query design from target information and the category strategy feature store. FOFA and Quake are primary mapping sources; Hunter is a dynamic domestic mapping supplement; 0.zone is an organization-association / attack-surface intelligence source and needs platform-specific query intent design.

This Skill is operated by AI. It first decomposes target clues, then uses an internal expert review group to produce query intents and scoped platform mappings for FOFA/Quake/zerozone/hunter. It must not execute collectors, read secrets, or call local tools.

## Internal Expert Review

Use an internal expert dialogue before producing the final JSON:

- Target Clue Analyst: split input into domain, subdomain, organization, ICP, certificate, page, icon, IP/CIDR, technology stack, and system-name clues.
- Category Feature Analyst: inspect supplied memory hints / strategy feature store and decide which target-category features should supplement this target.
- Query Intent Designer: create abstract query intents before platform syntax, separating mapping intents from 0.zone organization/attack-surface intents.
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
  "asset_clues": {},
  "query_intents": [],
  "query_tasks": []
}
```

## Constraints

- Output JSON only.
- Use Chinese in `purpose` and explanatory fields.
- Do not output Markdown or code fences.
- Do not expose the internal expert dialogue.
- First generate abstract `query_intents`, then map to platform queries.
- Do not mechanically translate FOFA/Quake mapping queries into 0.zone. For 0.zone, generate queries around root domain, official organization name, aliases, ICP/company/beian clues, certificate details, email domain, and high-value system keywords.
- Preferred execution shape: 0.zone / FOFA / Quake run independently first, their candidate assets are merged and deduplicated, then Hunter runs when configured as a domestic supplement.
- `mode=design_only` may describe fields and intent design, but should not output directly executable unauthorized target queries.
- `mode=executable_strategy` may output FOFA/Quake/zerozone/hunter `query_tasks` only when the caller explicitly needs a project strategy.
- Allowed query collectors: `fofa`, `quake`, `zerozone`, `hunter`.
- Every executable query must include explicit scope such as domain, root domain, IP, CIDR, organization, certificate subject, or equivalent target-bound scope.
- Treat FOFA/Quake/zerozone/hunter discoveries as candidates only. They require collect-agent DNS/real_ip/alive_probe before being called confirmed reachable assets.
- Do not include exploit, POC, payload, shell, brute-force, bypass, credentials, request headers, cookies, tokens, or local environment data.
