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


## Governance mode contract, Article 9-13 mapping and read-route tests

### Scope (second change in this PR)

- `rust/src/governance_mode.rs` (new): parsing of `AIGOV_RUNTIME_GOVERNANCE_ENFORCEMENT` and the decision rules for `off`,
  `shadow` and `enforced` (allowlisted and not), with fail-closed overlays. No route calls it yet.
- `docs/governance/runtime_enforcement_gate.md`, `README.md`: corrected. The preview endpoint `POST /v1/runtime/evaluate` and the
  overlay producers (`governance_summary`, `control_evaluations`, `override_ref`) are specified but not implemented.
- `docs/regulatory/ai-act-obligations.json`: obligation for Article 13 added.
- `conformity/ai-act-control-mapping.json`: every control for Articles 9–13 has an `assessment` of kind `implementation` (with
  existing code paths) or `human_assessment` (with existing documents). New control for Article 13.
- `docs/regulatory/article-13-deployer-information.md` (new): what the software supports and what a person must assess.
- `scripts/conformity_workflow_check.py`: rejects a Articles 9–13 control without a valid assessment or with a missing ref.
- `rust/tests/oidc_gate_http.rs`: tenant-boundary test extended to every ledger read route.

### Evaluation (second change in this PR)

| Command (repository root or `rust/`) | Result |
|---|---|
| `cargo test --locked --lib governance_mode` | 9 passed, 0 failed |
| `cargo test --locked --lib` | 358 passed, 0 failed, 0 ignored |
| `cargo test --locked --test oidc_gate_http` | 1 passed, 0 failed |
| `cargo clippy --locked --lib -- -D warnings` | passed |
| `make conformity-workflow-check` | OK |
| negative control: remove the Article 12 assessment | validator exits 1 (file restored afterwards) |
| `make gate` | Report gate passed. |
| `make core-runtime-examples-check`, `reference-integrations-check`, `reconstructible-demo-check`, `runtime-packaging-check`, `runtime-observability-check`, `lineage-governance-check` | all passed |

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

## Article 10 provenance test and OpenAPI (this update)

- `python/tests/test_dataset_provenance_snapshot.py` (new): 7 tests of `scripts/validate_dataset_provenance_snapshot.py`
  (sample accepted; missing identity fields, bad sources, bad checksum, unregistered approval and non-object governance refused;
  input not mutated). Result: 7 passed. The mapping now cites the script and this test for Article 10.
- `api/aigov-http-v1.openapi.yaml`: the team routes (`/api/me`, `/api/assessments`, `/api/compliance-workflow*`) are documented,
  with the `supabaseBearer` scheme and the `x-aigov-team-id` parameter. The document parses (16 paths). No repository check
  validates OpenAPI; this was checked by parsing only.
- `python3 scripts/conformity_workflow_check.py`: OK after the Article 10 change.

## Not implemented in this PR (exact status)

- `POST /v1/runtime/evaluate`, the governance overlay (`governance_summary`, `control_evaluations`), audit trace references and
  runtime-decision ledger enrichment: not implemented. The decision rules exist in `rust/src/governance_mode.rs` (9 tests) and no
  route applies them. The request and response schema is not defined anywhere in the repository, so no route was registered.
- Read authorization on Core routes: not implemented. The team role model in `rust/src/rbac.rs` applies to team memberships. Core
  callers authenticate with API keys (no role) or OIDC principals with the roles `approver`, `executor` and `agent`. Mapping those
  to the team capabilities is a decision that the repository does not make, so no mapping was invented.

## Human approval gate

- Not approved. Pending maintainer review.
- The migration changes the database schema. Apply it before deploying a build that expects 11 migrations (see
  `docs/operations/enterprise-team-api.md`). It creates tables only and changes no existing data.
- No merge, deployment or infrastructure change is part of this report.
