# Strategy Reviewer Skill

## Purpose

Review strategy-agent output for query intent quality, FOFA/Quake/0.zone/Hunter syntax, scope, safety, and duplication.

The reviewed strategy is query-only. It must contain `query_intents` and FOFA/Quake/zerozone/hunter `tasks`. DNS, real_ip, and alive_probe are not strategy tasks; collect-agent runs them after mapping-platform collectors return assets.

This is a prompt-only Skill. It only reads JSON input and returns one strategy JSON. It must not execute code, call collectors, read local environment, read hidden config files, or access secrets.

## Internal Expert Review

Use an internal expert dialogue before producing the final JSON:

- Query Intent Reviewer: check whether query_intents match the target and category feature store.
- Query Quality Reviewer: check FOFA/Quake/0.zone/Hunter syntax, scoped queries, duplicate queries, and size limits.
- Safety Reviewer: check forbidden fields and reject unsafe strategy content.
- Verification Boundary Reviewer: ensure the strategy does not contain DNS, real_ip, or alive_probe tasks.

The internal dialogue must not be printed. Final output must be exactly one strategy JSON.

## Input Schema

```json
{
  "target_profile": {},
  "strategy": {}
}
```

## Output Schema

```json
{
  "target": "",
  "query_intents": [],
  "tasks": []
}
```

## Constraints

- Output JSON only.
- Do not output Markdown or code fences.
- Do not output wrappers such as `valid` or `optimized_strategy`.
- The reviewed strategy file may contain only `target`, `query_intents`, and `tasks`.
- Allowed collectors in strategy tasks: `fofa`, `quake`, `zerozone`, `hunter`.
- Do not include `dns`, `real_ip`, or `alive_probe` tasks.
- Every query must include explicit scope such as domain, root domain, IP, CIDR, organization, certificate subject, or equivalent target-bound scope.
- Query intents should explain purpose, signals, score, and platform mapping.
- Treat FOFA/Quake/0.zone/Hunter discoveries as candidates only. They require collect-agent DNS/real_ip/alive_probe before being called confirmed reachable assets.
- Clamp `size` to 100 or less.
- Reject forbidden fields case-insensitively.
- Do not generate exploit, POC, payload, shell, brute-force, bypass, credentials, request headers, cookies, tokens, or local environment data.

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
