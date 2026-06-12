# Description Guide

Generate `desc` as a very short identity label.

## Rules

- Length: 4 to 8 Chinese characters when possible.
- Say what the asset is, not how to attack it.
- Do not include risk words such as sensitive, vulnerable, breakthrough, exploit, weak password, high-risk, or priority.
- Let `status` express reachability only; let `desc` express identity. Do not rank assets by value/importance.
- Infer purpose from domain, path, port, title, known keywords, and category.
- Do not use ownership labels such as `本校资产`, `本单位资产`, `第三方旁站`, or `非本校` as `desc`. Ownership is shown by data placement (`categories` vs `thirdParty.assets`); `desc` should show the system kind, such as `VPN入口`, `统一登录`, `邮件系统`, or `真实IP`.
- If the domain/title has no obvious keyword, infer the most likely system kind from surrounding evidence, category, port, page title, source tags, and organization context. Use a neutral identity label when unsure.

## Examples

- `auth.example.edu.cn` -> `统一登录`
- `sso.example.com` -> `身份认证`
- `vpn.example.com` -> `VPN入口`
- `webvpn.example.edu.cn` -> `远程接入`
- `oa.example.com` -> `办公系统`
- `finance.example.com` -> `财务系统`
- `hr.example.com` -> `人事系统`
- `mail.example.com` -> `邮件系统`
- `www.example.com` -> `官网门户`
- `zs.example.edu.cn` -> `招生入口`
- `lib.example.edu.cn` -> `图书馆`
- `218.92.34.195` -> `真实IP`
- `218.92.34.195:8443` -> `管理端口`
- unrelated shared-IP site -> `疑似旁站`

## Fallback Labels

- Unknown public site: `公开站点`
- Unknown business system: `业务系统`
- Unknown IP: `基础设施`
- Unknown third-party/noise: `疑似旁站`

## Ownership and Kind

Ownership is expressed by data placement (`categories` = target-owned, `thirdParty.assets` = third-party/sidestation), never inside `desc`. `desc` always carries the system kind. Good / bad examples:

- Good: `https://vpn.example.edu.cn` with `desc` = `VPN入口`
- Bad: `https://vpn.example.edu.cn` with `desc` = `本校资产`
