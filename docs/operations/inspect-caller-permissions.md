# Inspect a caller's live team permissions

The operations starter's `permissions` command validates an already supplied
inventory. If the deployment has the [enterprise team API](enterprise-team-api.md)
enabled, `GET /api/me` instead reads the authenticated caller's current team
memberships from PostgreSQL and returns each role and its derived permissions.
It requires the enterprise JWT, not a Core API key. It does not list other
users, and it does not enumerate ledger API keys, OIDC grants or organization-wide
permissions. Do not equate any of these inventories.

For a **disposable local test only**, use a synthetic user with a valid test JWT.
Load the JWT in a private shell without tracing, and do not save or share it.
The following example reports roles and permission flags, suppresses identifiers
and team names, and follows no redirects. A user with no team memberships
receives an empty list, not an unrestricted grant.

```bash
set -o pipefail
set +x
read -r -s -p 'Synthetic enterprise JWT: ' jwt; printf '\n' >&2
printf 'Authorization: Bearer %s\n' "$jwt" |
  curl -q --silent --show-error --fail --noproxy '*' --max-time 5 \
    --header @- http://127.0.0.1:8088/api/me |
  jq -e 'if (.teams | type) == "array" then
    [.teams[] | {role, permissions}]
  else error("missing team inventory") end'
rc=$?
unset jwt
test "$rc" -eq 0
```

With a fresh, **disposable** PostgreSQL database and `openssl`, use the existing
integration test in `rust/` for a reproducible check. It applies the repository
migrations, seeds synthetic memberships, runs the actual HTTP router and uses
a loopback test key server rather than a hosted identity provider. Never supply
a production database URL.

```bash
DATABASE_URL="$DISPOSABLE_DATABASE_URL" \
  cargo test --locked --test enterprise_api_http -- --ignored
```

The two-team caller must receive the promotional grant only in its
compliance-officer team, not in its viewer team. The test also checks missing
and unverifiable credentials, an identity with no memberships, and isolation
from another team's workflow rows. Nothing here changes production roles or
proves that a specific deployed instance is configured.
