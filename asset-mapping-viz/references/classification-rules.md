# Classification Rules

Classify assets by semantic purpose, not only by source platform or discovery channel. Category names should adapt to the target type and the actual asset set.

## Common Semantic Rules

- `auth`, `sso`, `cas`, `login`, `passport`, `account`, `idp`, `oauth`:
  classify as unified identity, login, or authentication.

- `vpn`, `webvpn`, `sslvpn`, `remote`, `rdp`, `vdi`, `zero-trust`, `ztna`:
  classify as VPN and remote access.

- `admin`, `manage`, `manager`, `console`, `dashboard`, `backend`, `control`, `后台`, `管理`, and non-standard management ports:
  classify as management systems.

- `finance`, `pay`, `payment`, `hr`, `oa`, `erp`, `crm`, `workflow`, `portal-office`, `财务`, `人事`, `办公`, `审批`:
  classify as core business systems.

- `mail`, `mx`, `exchange`, `owa`, `smtp`, `imap`, `pop3`, `pmail`, `webmail`:
  classify as mail systems.

- Raw IPv4/IPv6 addresses, IP ranges, C-segment hints, exposed IP:port entries, gateway-like hosts, and infrastructure hostnames:
  classify as real IP and infrastructure.

- CDN, WAF, object storage, vendor callback, analytics, or unrelated domains:
  classify as third-party or sidestation when ownership is not clearly target-owned.

- Remaining public websites:
  classify according to target type and visible semantics.

## Target-Type Adaptation

Generate category titles flexibly. Do not lock every target into the same categories.

- School or university:
  use categories such as external portal, unified identity, admission and teaching, library, school/department site groups, functional departments, VPN and remote access, infrastructure.

- Enterprise:
  use categories such as corporate portal, identity and office, product lines, subsidiary assets, customer systems, core business, mail, VPN and remote access, infrastructure.

- Government:
  use categories such as public service portal, online service hall, department sites, internal office, identity systems, mail, VPN and remote access, infrastructure.

- Hospital or healthcare:
  use categories such as public portal, appointment and patient service, medical systems, administrative office, identity systems, mail, VPN and remote access, infrastructure.

- Unknown or mixed target:
  use neutral titles such as public websites, authentication and login, core systems, management systems, mail systems, infrastructure, third-party or noise.

## Category Construction

- Prefer 5 to 9 top-level categories for readability.
- Merge very small low-signal categories into a broader public site or infrastructure category.
- Keep `thirdParty` separate from normal categories.
- Put each asset in exactly one primary category.
- If a category contains only unrelated or noisy assets, consider moving those assets to `thirdParty.assets`.
- For high-value assets, ownership is represented by placement: target-owned assets stay under `categories`, while third-party or sidestation assets go under `thirdParty.assets`. Do not use category titles or `desc` values such as `本校资产`, `第三方旁站`, or `非本校` as the kind label.
