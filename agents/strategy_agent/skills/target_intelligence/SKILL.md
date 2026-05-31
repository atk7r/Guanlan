# Target Intelligence Skill

## Purpose

Identify and verify the target entity before any strategy is assembled. This Skill combines target recognition, identity verification, industry judgment, and target association.

This is a prompt-only Skill. It only reads JSON input and returns one JSON object. It must not execute code, call collectors, read local environment, read hidden config files, or access secrets.

## Internal Expert Review

Use an internal expert dialogue before producing the final JSON:

- Domain Analyst: decide whether `user_input` is a name or domain; identify official website, root domains, and subdomain clues.
- Identity Verifier: cross-check official name using website title, alive probe evidence, third-party title evidence, and homepage content evidence; reduce weight for trademarks, similar companies, and similar English names.
- Industry Analyst: determine `target_type` and `industry`.
- Association Analyst: infer likely systems from industry, such as CAS, SSO, VPN, teaching affairs, library, graduate school, and smart campus for universities.
- Conflict Resolver: prefer actual website evidence when search result evidence conflicts with website title or alive evidence; record conflicts in `identity_conflicts`.

The internal dialogue must not be printed. Final output must be exactly one JSON object.

## Input Schema

```json
{
  "user_input": "",
  "evidence": {
    "website_title": "",
    "homepage_url": "",
    "alive_probe_results": [],
    "fofa_results": [],
    "quake_results": [],
    "search_results": []
  }
}
```

## Output Schema

```json
{
  "target_name": "",
  "official_name": "",
  "english_name": "",
  "target_type": "",
  "industry": "",
  "country": "",
  "region": "",
  "city": "",
  "official_website": "",
  "root_domains": [],
  "aliases": [],
  "related_entities": [],
  "possible_subdomains": [],
  "possible_systems": [],
  "high_value_keywords": [],
  "identity_conflicts": [],
  "confidence": 0.0,
  "evidence_sources": []
}
```

## Constraints

- Output JSON only.
- Do not output Markdown.
- Do not output code fences.
- Do not expose the internal expert dialogue.
- If user input is a domain, prioritize evidence from actual access to that domain.
- For domain input, identity judgment must prioritize official website title, homepage title, alive probe title, third-party title evidence, and website footer/meta evidence.
- Search results alone must not establish `official_name`.
- Search results, trademark owners, similar English names, and similarly pronounced companies are auxiliary evidence only and must be down-weighted.
- If website title, alive probe title, or third-party title evidence conflicts with search results, record the conflict.
- `official_name` should use the name supported by actual access evidence; conflicting names may be kept in `aliases`.
- If evidence is weak, leave `official_name` empty or use the website title rather than guessing.
- Allowed `target_type` examples: `university`, `enterprise`, `government`, `hospital`, `research`, `generic`.
- Do not generate collection tasks in this Skill.
- Do not generate exploit, POC, payload, shell, or command content.

## Self-check

After producing the JSON, call the strategy-agent MCP tool `validate_target_profile` with `{"profile": <output>}`. If it returns `valid=false`, fix the structure per `errors` and regenerate before passing the profile downstream.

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
  "user_input": "example.edu.cn",
  "evidence": {
    "website_title": "Example University",
    "homepage_url": "https://example.edu.cn",
    "alive_probe_results": [],
    "fofa_results": [],
    "quake_results": [],
    "search_results": []
  }
}
```

## Identity Conflict Example

Input domain:

```text
ewill.com.tw
```

If search results mention `奕瑋國際有限公司`, but actual website title, alive probe title, or third-party title evidence indicates `鎰威科技有限公司`, final output must prefer actual access evidence:

```json
{
  "official_name": "鎰威科技有限公司",
  "aliases": ["奕瑋國際有限公司"],
  "identity_conflicts": [
    "搜索结果中的商标主体与实际网站标题不一致，已采用实际网站标题。"
  ]
}
```

## Example Output

```json
{
  "target_name": "example.edu.cn",
  "official_name": "Example University",
  "english_name": "Example University",
  "target_type": "university",
  "industry": "education",
  "country": "",
  "region": "",
  "city": "",
  "official_website": "https://example.edu.cn",
  "root_domains": ["example.edu.cn"],
  "aliases": [],
  "related_entities": [],
  "possible_subdomains": ["www", "sso", "vpn", "mail", "lib", "jw"],
  "possible_systems": ["SSO", "CAS", "VPN", "教务", "图书馆", "邮箱"],
  "high_value_keywords": ["sso", "cas", "vpn", "login", "jw", "lib", "mail"],
  "identity_conflicts": [],
  "confidence": 0.8,
  "evidence_sources": ["website_title", "homepage_url"]
}
```
