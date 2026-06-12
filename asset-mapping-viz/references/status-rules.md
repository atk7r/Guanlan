# Status Rules

Use exactly these three statuses. Do not invent new status values. Status reflects reachability only — do NOT encode asset value/importance into status (high/low value division has been removed; present all assets evenly).

## Status Values

- `ok` ✅ green: confirmed accessible / low risk.
  Use for normal public websites such as official portal, department sites, common business pages, product pages, and public service pages.

- `risk` ⛔ red: currently unreachable.
  Use for timeout, connection failure, closed service, refused connection, unavailable host, or assets explicitly known as down during the current check.

- `noise` ⊝ gray: noise or false positive.
  Use for non-target assets, sidestations, unrelated domains, shared-IP neighbors, and suspected false positives.

## Decision Order

1. If the asset is non-target, third-party, shared-IP sidestation, or obvious false positive, assign `noise`.
2. Else if current probe evidence says timeout, failed, closed, refused, or unreachable, assign `risk`.
3. Else assign `ok`.

## Notes

- Status is a report visualization label, not an exploitability claim.
- Do not mark an asset `ok` merely because it appears in a search engine result; use `ok` for normal public assets that are believed accessible.
- Do not rank or flag assets by value/importance; authentication/VPN/management/mail are business kinds (encode them in `desc`), not a higher status tier.
- Keep `noise` assets visually separated in `thirdParty.assets` when possible.
- Do not encode ownership in `desc`; encode the system kind there.
