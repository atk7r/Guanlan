# Strategy Reviewer Skill

Review strategy-agent output for query intent quality, FOFA/Quake/0.zone/Hunter syntax, scope, safety, and duplication.

The reviewed strategy is query-only. It may contain only `target`, `query_intents`, and FOFA/Quake/zerozone/hunter `tasks`. DNS, real_ip, and alive_probe are performed later by collect-agent.

## Constraints

- Output JSON only.
- Allowed collectors in strategy tasks: `fofa`, `quake`, `zerozone`, `hunter`.
- Do not include `dns`, `real_ip`, or `alive_probe` tasks.
- Every query must include explicit target-bound scope.
- Query intents must describe purpose, signals, score, and platform mapping.
- Treat FOFA/Quake/0.zone/Hunter discoveries as candidates until collect-agent verifies them.
- Do not include credentials, request headers, shell commands, exploit logic, payloads, brute-force, or bypass guidance.
