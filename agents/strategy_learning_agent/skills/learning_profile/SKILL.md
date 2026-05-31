# Learning Profile Skill

## Purpose

Generate an AI-derived learning configuration for `strategy_learning_agent`.

This Skill does not learn from assets directly and does not execute collectors. It produces keyword candidates and pattern markers from the provided target profile, strategy, memory hints, and collect summary. The learner then checks which candidates actually appear in confirmed or high-quality assets.

## Input Schema

```json
{
  "target_profile": {},
  "strategy": {},
  "memory_hints": [],
  "collect_summary": {}
}
```

## Output Schema

```json
{
  "high_value_keywords": [],
  "keyword_candidates": [],
  "pattern_markers": [],
  "default_pattern": "general_domain_scope",
  "max_learned_keywords": 20,
  "source": "ai_skill",
  "rationale": []
}
```

## Constraints

- Output JSON only.
- Use Chinese in `rationale`.
- Do not execute tools.
- Do not read local files.
- Do not include credentials, cookies, tokens, request headers, or `.env`.
- Do not provide attack steps, exploit logic, payloads, brute-force guidance, or bypass suggestions.
- Keywords must be inferred from input context, not from a hardcoded code list.
- Keywords only support strategy learning statistics; they do not confirm reachability.
- `keyword_candidates` are reusable terms that may become next-round FOFA/Quake field query supplements after they are observed in collect results.

## Self-check

After producing the JSON, call the learning-agent MCP tool `validate_learning_profile` with `{"profile": <output>}`. If it returns `valid=false`, fix per `errors` (list fields must be arrays, `max_learned_keywords` in [1,50]) and regenerate before the learner consumes it.
