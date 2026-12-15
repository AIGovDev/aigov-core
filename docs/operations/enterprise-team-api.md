# Enterprise team API (`/api/*`)

This is the team-scoped console surface described in `ENTERPRISE_LAYER.md`. It is a separate authentication surface from the Core
ledger routes:

| Surface | Routes | Authentication |
|---|---|---|
| Core ledger | `/evidence`, `/bundle*`, `/verify*`, `/compliance-summary*`, `/api/export/{run_id}`, `/execution-authorizations/...` | API keys, or OIDC/JWT identity rules (`docs/authentication-guide.md`) |
| Team API | `/api/me`, `/api/assessments`, `/api/compliance-workflow*` | Supabase-issued JWT (`auth::require_user`), then stored team membership |

The team API never writes the audit ledger and never changes a compliance verdict. `GET /compliance-summary` remains the only
authoritative compliance decision. A `compliance_workflow` row is a review queue entry.

## Configuration

- `SUPABASE_URL` (required): the project URL. The issuer is `<SUPABASE_URL>/auth/v1`, and the key set is fetched from
  `<SUPABASE_URL>/auth/v1/.well-known/jwks.json`. Without it, `/api/*` returns `503 ENTERPRISE_AUTH_NOT_CONFIGURED`.
- `SUPABASE_JWT_AUD` (optional): when set, the token's `aud` must contain this value.

Verification: RS256 only, `exp` validated, issuer pinned. The key set is cached for five minutes. Its fetch has a five-second
timeout, and redirects are not followed. A token whose `kid` is not in the cached key set is refused with `401` until the cache
is refreshed. Rotating a key therefore takes effect within five minutes.

## Identity, team and role

1. The user is the `sub` of the verified token.
2. The team comes only from a stored `team_members` row. Nothing creates teams or memberships. Administrators add them directly in
   the database.
3. The optional `x-aigov-team-id` header selects one of the caller's own memberships. It never proves membership.
   - Header present and not a membership: `403 NOT_A_TEAM_MEMBER`.
   - Header malformed: `400 INVALID_TEAM_ID`.
   - No header, one membership: that team is used.
   - No header, several memberships: `400 TEAM_SELECTION_REQUIRED`. The body lists the teams; `GET /api/me` returns them too.
   - No header, no membership: `403 NO_TEAM_MEMBERSHIP`.
4. The role is the `team_members.role` of that membership. Permissions come from `rust/src/rbac.rs`:

| Role | `review_queue_view` | `artifact_view` | `decision_submit` | `promotion_action` |
|---|:-:|:-:|:-:|:-:|
| `admin` / `owner` | yes | yes | yes | yes |
| `compliance_officer` | yes | yes | yes | yes |
| `risk_officer` | yes | yes | yes | yes |
| `reviewer` (legacy `member`) | yes | yes | yes | no |
| `viewer` (and any unknown role) | yes | yes | no | no |

A denied action returns `403 INSUFFICIENT_ROLE` with `details.required` naming the permission.

## Routes

| Route | Permission | Effect |
|---|---|---|
| `GET /api/me` | authenticated | The caller's user id and every team membership with role and permissions. Needs no team selector. |
| `GET /api/assessments` | `artifact_view` | Assessments of the selected team, newest first. |
| `POST /api/assessments` | `decision_submit` | Creates a draft assessment. `system_name`, `intended_purpose` and `risk_class` are required, non-empty strings. |
| `GET /api/compliance-workflow[?state=...]` | `review_queue_view` | The team's workflow rows, optionally filtered by state. |
| `POST /api/compliance-workflow` | `decision_submit` | Registers `run_id` in `pending_review`. Idempotent: a repeat returns the existing row. |
| `POST /api/compliance-workflow/{run_id}/review` | `decision_submit` | `{"decision":"approve"\|"reject"}` from `pending_review` to `approved` or `rejected`. |
| `POST /api/compliance-workflow/{run_id}/promotion` | `promotion_action` | `{"decision":"allow"\|"block"}` from `approved` to `promotion_allowed` or `promotion_blocked`. |

Workflow states: `pending_review`, `approved`, `rejected`, `promotion_allowed`, `promotion_blocked`. The transition is one
conditional database update, so two concurrent decisions cannot both apply. A transition from the wrong state returns
`409 INVALID_STATE`. An unknown run returns `404 WORKFLOW_NOT_FOUND`. A decision outside the step's vocabulary returns
`400 INVALID_DECISION`.

Every workflow response carries `"ledger_authoritative": false`.

## Migration `0011_enterprise_teams.sql`

The migration creates four tables and their indexes: `teams`, `team_members`, `assessments` and `compliance_workflow`. It uses
`create table if not exists`, changes no existing table, and deletes nothing. It needs PostgreSQL 13 or later (for
`gen_random_uuid()`).

With `AIGOV_AUTO_MIGRATE=true`, Core applies the migrations in `rust/migrations` at startup (`db::run_sqlx_migrations`, called from
`aigov_api.rs`). Without it, apply them before starting the new build. The number of applied migrations is checked against
`EXPECTED_SQLX_MIGRATION_COUNT` (11 in this build, `rust/src/db.rs`). `GET /ready` reports `migrations_complete: false` until
the database has all of them, and the ledger migration tooling refuses to run against an incomplete database. Verify with
`select count(*) from _sqlx_migrations where success` (expected: 11).

Existing deployments that do not use the team API can apply it at any time; no route reads the tables until the enterprise
routes are used.

## Tests

- `cargo test --locked --lib enterprise_api`: request parsing, review and promotion transitions, run id validation.
- `DATABASE_URL=<disposable database> cargo test --locked --test enterprise_api_http -- --ignored`: runs the migrations on the
  disposable database, serves a loopback key set, and checks membership, cross-team denial, role permissions, idempotent
  registration, review and promotion transitions, the state filter, and team isolation of the queue.

## Out of scope

- Creating teams, adding members, changing roles, and deactivating users. Administration is done in the database for now.
- Hosted-provider configuration. The tests use a loopback key set, not a live Supabase project.
- Any connection between a workflow decision and the ledger. Promotion here does not append `human_approved` or `model_promoted`
  evidence; those still come only from `POST /evidence`.
