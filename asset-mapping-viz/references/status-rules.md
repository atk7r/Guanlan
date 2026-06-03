# Status Rules

Use exactly these four statuses. Do not invent new status values.

## Status Values

- `high` ⭐ yellow: high value / needs attention.
  Use for authentication, VPN, management backend, finance, mail, management ports, real IP, IP:port services, and assets that may contain sensitive information or management functions.

- `ok` ✅ green: confirmed accessible / low risk.
  Use for normal public websites such as official portal, department sites, common business pages, product pages, and public service pages.

- `risk` ⛔ red: currently unreachable.
  Use for timeout, connection failure, closed service, refused connection, unavailable host, or assets explicitly known as down during the current check.

- `noise` ⊝ gray: noise or false positive.
  Use for non-target assets, sidestations, unrelated domains, shared-IP neighbors, and suspected false positives.

## Decision Order

1. If the asset is non-target, third-party, shared-IP sidestation, or obvious false positive, assign `noise`.
2. Else if current probe evidence says timeout, failed, closed, refused, or unreachable, assign `risk`.
3. Else if the asset is authentication, VPN, management, finance, mail, real IP, IP range, or management port, assign `high`.
4. Else assign `ok`.

## Notes

- Status is a report visualization label, not an exploitability claim.
- Do not mark an asset `ok` merely because it appears in a search engine result; use `ok` for normal public assets that are believed accessible.
- Use `high` for assets worth priority review even if they are normal business systems.
- Keep `noise` assets visually separated in `thirdParty.assets` when possible.
- The high-value list groups assets by ownership first: target-owned assets from `categories`, and third-party or sidestation assets from `thirdParty.assets`. Do not encode ownership in `desc`; encode the system kind there.
