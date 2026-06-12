---
name: asset-mapping-viz
description: Generate network asset mapping visualizations from messy domain/IP asset lists. Use when the user provides assets and wants automatic semantic grouping, status labels, short descriptions, or an offline HTML architecture/map diagram for security assessment, OSINT, attack-surface inventory, or penetration-test reporting across schools, enterprises, governments, hospitals, or other organizations.
---

# Asset Mapping Viz

Use this skill when the user provides a batch of network assets, such as domains, URLs, IPs, IP:port entries, or mixed asset inventory, and asks for an asset architecture diagram, network asset mapping visualization, attack-surface visualization, or security report map.

## Workflow

1. Read `references/classification-rules.md`.
   Classify assets by business semantics. Adapt category titles to the target type instead of hard-coding one organization type.

2. Read `references/status-rules.md`.
   Assign one of three reachability statuses to every asset: `ok`, `risk`, or `noise`. Do not encode asset value/importance into status (the high/low-value division has been removed).

3. Read `references/desc-guide.md`.
   Generate a short `desc` label for every asset.

4. Produce a JSON object matching this data shape:

   ```json
   {
     "org": "目标名称",
     "categories": [
       {
         "title": "分类名",
         "color": "blue",
         "icon": "🌐",
         "assets": [
           { "value": "https://www.example.com", "status": "ok", "desc": "官网门户" }
         ]
       }
     ],
     "thirdParty": {
       "title": "第三方/旁站",
       "assets": [
         { "value": "https://side.example.net", "status": "noise", "desc": "非本单位" }
       ]
     },
     "notes": [
       "本图基于已知资产分类整理，便于安全评估与渗透测试。"
     ]
   }
   ```

5. Render with `assets/template.html`.
   Replace only the top-level `const data = ...` object with the generated JSON. Keep the HTML/CSS/JS template logic unchanged.

## Data And Template Separation

- Treat `assets/template.html` as a reusable rendering shell.
- For a new school, enterprise, government agency, hospital, or other target, regenerate only the JSON data.
- Do not hard-code a concrete organization, domain, asset, or report conclusion in the template.
- Keep risk meaning in `status`; keep asset identity in `desc`.
- Keep ownership in the data placement: normal `categories` means local/target-owned assets, while `thirdParty.assets` means third-party or sidestation assets. Do not write ownership as `desc`; write the system kind such as `VPN入口`, `统一登录`, `邮件系统`, `真实IP`, or `管理端口`. Do not rank or flag assets by value/importance.
- Sort assets by semantic kind when preparing data whenever the user asks for a polished report view.

## Output Guidance

- Return the final HTML file path when writing files.
- When the user only asks for data, return the JSON object without rendering.
- When the user asks for a complete visualization, provide both the generated JSON and the rendered HTML.
- If evidence is insufficient to determine ownership, put the asset into `thirdParty.assets` or mark it as `noise` with a neutral `desc`.
