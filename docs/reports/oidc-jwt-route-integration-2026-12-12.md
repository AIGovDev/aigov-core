# OIDC/JWT route integration: tenant binding tests and documentation (2026-12-12)

## Scope

Core already verifies OIDC/JWT bearer tokens on the ledger routes (`rust/src/oidc.rs`, `rust/src/audit_api_key.rs`
`gate_audit_routes_with_state`). This change does not add a second authentication path. It adds regression tests for the tenant
binding on the ledger reads, one fail-closed test for an unreachable key set, and documentation of which routes accept a JWT
and how a user maps to a tenant.

The module `rust/src/auth.rs` (`require_user`, Supabase JWT) is not called by any route and is not changed. Its subject is a
user UUID with no tenant mapping in Core, so it is not used for routing or tenant decisions.

## Tenant binding (authoritative mapping)

- The tenant comes from the matched identity rule in `AIGOV_OIDC_RULES_JSON` (`tenant`). Core does not read a tenant from a
  token claim, from `X-AIGov-Project`, or from the request. The gate sets the resolved tenant from the principal, and the
  ledger handlers use it.
- Tests added in `rust/tests/oidc_gate_http.rs` (section 7): two workload identities, `svc-agent` (tenant-a) and `svc-agent-b`
  (tenant-b), write one run each through `POST /evidence`. Then:
  - a valid JWT reads its own run through `GET /verify/{run_id}` (200) and `GET /api/export/{run_id}` (200, contains its event);
  - tenant-b's token does not see tenant-a's event in `/api/export/{run_a}`, and tenant-a's token does not see tenant-b's in
    `/api/export/{run_b}`;
  - `GET /verify/{run_a}` without a credential returns 401, and with a token signed by an unknown key returns 401 `JWT_UNKNOWN_KEY`.
- Workload agents rather than human approvers are used for the write: an approver token may only post approval events, which
  need a prior governance chain (`risk_reviewed`, assessment and risk IDs) that is out of scope for a tenant-binding test.

## Fail-closed key set

- New unit test `oidc::tests::unreachable_key_set_fails_closed_for_any_token` (`rust/src/oidc.rs`): with no listener on the
  configured JWKS URL, a valid token is refused with `JWKS_UNAVAILABLE`. The verifier does not fall back to a built-in key.
- Reviewed in `rust/src/oidc.rs` (`refresh`, `key_for`): the fetch has a 5-second timeout, no redirects, a 64 KiB size limit and a
  32-key limit; a failed refresh on a stale cache fails closed; an unknown `kid` triggers at most one refresh per
  `AIGOV_OIDC_JWKS_MIN_REFRESH_SECONDS`. No defect was found in these paths.

## Commands and results

| Command | Result |
|---|---|
| `cargo test --locked --lib oidc` (in `rust/`) | 36 passed, 0 failed (35 before, plus the new fail-closed test) |
| `cargo test --locked --test oidc_gate_http` | 1 passed, 0 failed (the scenario function is extended, not duplicated) |
| `cargo test --locked` (full crate, in `rust/`) | 558 passed, 0 failed, 46 ignored (ignored tests need a live PostgreSQL) |
| `python3 scripts/gate_reports.py` (`make gate`) | see the record below |

## Not verified here

- Rotation of signing keys end to end (a new key published after the cache is warm). The refresh rules are documented and
  reviewed, but no test drives a rotation.
- A real hosted identity provider. The tests use a local loopback JWKS server.
- Any provider's claim conventions beyond the `sub`, `client_id`/`azp`, `iss`, `aud`, `exp`, `nbf`, `iat` claims that Core reads.
- Deployment: no environment was configured with `AIGOV_OIDC_*` variables.

## Out of scope

- Enterprise-wide identity and access management (provisioning, groups, MFA, session lifetime, revocation beyond removing a
  rule or key). Authentication here does not make Core an IAM system.
- Console or dashboard sessions. Their Supabase user model is not enforced by Core.
- Per-route role checks on read routes. Only ingest checks the role for each event type, and
  `GET /execution-authorizations/{run_id}/{authorization_id}/status` also requires the executor role and the same tenant.

## Evaluation gate

- Tests above pass on the branch. Failing cases are checked by code; the positive control (tenant-a's own export contains its
  event) shows that the containment assertions can fail.
- The change does not alter API-key behavior, the ledger format, the export schema, or any environment default.
- The only behavioral change is in tests and documentation. `CONTRIBUTING.md` now names the OIDC rule as a tenant source.

## Human approval gate

- Not approved. This report is for maintainer review. The pull request is a draft against `staging` and is not merged.
- No production-readiness claim is made.
