# Enterprise team API: Supabase JWT, stored membership, RBAC, workflow (2026-12-12)

## Scope

Implements the documented team API (`/api/me`, `/api/assessments`, `/api/compliance-workflow*`) that `ENTERPRISE_LAYER.md`
described but the router did not mount. The routes are mounted outside the Core ledger gate. Authentication is the Supabase JWT
path in `rust/src/auth.rs`. Team and role come only from a stored `team_members` row.

Changes:

- `rust/src/enterprise_api.rs` (new): routes, team resolution, permission checks, workflow transitions.
- `rust/migrations/0011_enterprise_teams.sql` (new, additive): `teams`, `team_members`, `assessments`, `compliance_workflow`.
- `rust/src/db.rs`: migration count 11; `list_assessments` and `transition_workflow` (one conditional update); removal of
  `get_default_team_for_user` and `bootstrap_team_for_user`, which created teams implicitly.
- `rust/src/aigov_api.rs`: merges the team router after the ledger routes, with the same time and body limits and no Core gate.
- `rust/src/auth.rs`: the JWKS fetch has a five-second timeout and does not follow redirects.
- `rust/tests/enterprise_api_http.rs` (new): HTTP test against PostgreSQL and a loopback key set.
- Docs: `docs/operations/enterprise-team-api.md` (new), `docs/authentication-guide.md`, `ENTERPRISE_LAYER.md`.

## Evaluation gate

Commands run in `rust/` unless noted:

| Command | Result |
|---|---|
| `cargo test --locked --lib enterprise_api` | 5 passed, 0 failed |
| `DATABASE_URL=postgres://postgres@127.0.0.1:55500/enterprise_test cargo test --locked --test enterprise_api_http -- --ignored` | 1 passed, 0 failed (PostgreSQL 16 in a throwaway instance on port 55500; migrations applied by the test) |
| `cargo test --locked --lib` | 349 passed, 0 failed (includes the migration count test) |
| `cargo test --locked` (whole crate, `DATABASE_URL` unset) | 563 passed, 0 failed, 47 ignored (the PostgreSQL-gated tests, including the team test) |
| `make gate` (repository root) | Report gate passed. |
| `git diff --check` | clean |

What the HTTP test checks: missing and forged tokens are refused; `/api/me` lists only stored memberships; a caller without a
membership is denied; several memberships without a selector are refused; a malformed selector is refused; a selector naming a
team the caller does not belong to is denied (no membership implied); a viewer reads but cannot submit, and the denial names the
permission; the decision and promotion permissions follow `rbac.rs`; registration is idempotent; review moves only from
`pending_review`; promotion needs `promotion_action` and moves only from `approved`; a second transition is `409 INVALID_STATE`;
an unknown run is `404`; invalid decisions and state filters are `400`; one team's queue is not visible to another team.

## Boundary

- No team route writes to `audit_log` or calls a ledger function. Workflow responses carry `ledger_authoritative: false`.
- `GET /compliance-summary` is unchanged and remains the only authoritative compliance decision.
- Membership is not created by any route. `bootstrap_team_for_user` was removed because it inserted teams implicitly.

## Not verified here

- The team test runs against a PostgreSQL 16 instance started locally. It has not been run in CI's multi-host job.
- Supabase itself: the tests use a loopback key set with the same token shape. No live Supabase project was contacted.
- Key rotation: a token whose `kid` is not in the cached key set is refused until the five-minute cache refreshes. No test covers
  a rotation.
- The OpenAPI document does not yet describe the team routes.

## Human approval gate

- Not approved. Pending maintainer review.
- The migration changes the database schema. Apply it before deploying a build that expects 11 migrations (see
  `docs/operations/enterprise-team-api.md`). It creates tables only and changes no existing data.
- No merge, deployment or infrastructure change is part of this report.
