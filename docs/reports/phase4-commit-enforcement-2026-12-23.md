# Phase 4, step 2: commit-time enforcement of authorizations on the PostgreSQL ledger (2026-12-23)

## Scope

Phase 4 step 2: the hybrid-signed authorizations of step 1 are enforced at commit time on the PostgreSQL ledger.

- `rust/migrations/0014_authorization_revocations.sql`: an append-only `authorization_revocations` table. The migration guard is 14.
- `rust/src/pg_authorization.rs`:
  - `record_approval`: verifies a human approval and records it as a `human_approved` ledger event whose id is the approval id. The existing
    single-use gate in `pg_ledger::append` then has the record it consumes.
  - `record_revocation`: verifies a revocation for the tenant and stores it. A refused artifact is not stored.
  - `load_revoked`: the ids revoked as of the verifier's times. Each stored revocation is verified again before it counts.
  - `append_authorized`: verifies the authorization (signature, tenant scope, binding, expiry, revocation, linked approval) and appends the
    event it allows, consuming the approval in the same transaction. A second use of the approval fails at the database.
- `rust/tests/authorization_pg.rs`: 7 PostgreSQL tests.

## Why the approval is the consumed key

The existing append path already consumes a recorded approval atomically with the ledger write, and rejects a second use with `ApprovalConsumed`.
Keying the single use on the approval gives two properties at once: a replay of the same authorization is refused, and a second authorization for the
same approval is refused. One approval authorizes one call.

## Demonstrated against PostgreSQL (synchronous standby)

- An approved authorization commits once; the approval is a recorded ledger event; a replay writes nothing.
- A second authorization for the same approval is refused as a replay.
- An authorization whose approval was never recorded writes nothing (`ApprovalNotRecorded`).
- A recorded revocation refuses the authorization before commit (`authorization_revoked`); only the approval remains in the ledger.
- A revocation for another tenant is refused by the signer, and a forged one is refused by `record_revocation` and not stored.
- A t2 executor presenting a t1 authorization is refused (`tenant_mismatch`); a tampered authorization is refused; neither writes an event.
- Four concurrent submissions of one authorization: exactly one commits, three are refused as replays.

## What this step does not do (stated plainly)

- **The HTTP ingest endpoint is not yet wired to these functions.** `post_evidence` still uses the legacy approval flow. Wiring it needs a
  request format for authorizations and approvals, and is the next step.
- **The revocation window is not closed.** Revocations are read before the append, not under the ledger head lock. A revocation that commits in that
  window is not seen by that append. Closing it needs the revocation read inside the append transaction.
- The approval is recorded as a ledger event with a payload that includes the approval envelope. Its single use is enforced by the existing gate,
  which applies to approvals recorded by `record_approval` as well as to the legacy approvals.
- The existing Ed25519 authorization path (`execution_authorization.rs`) is unchanged.
- No Python parity or shared vectors yet for these artifacts.

## Test results

- `cargo test --locked` (PostgreSQL variables unset): 828 passed, 0 failed, 68 ignored (the 7 new PostgreSQL tests are among the ignored).
- `authorization_pg` (PostgreSQL, opt-in): 7 passed. Existing PostgreSQL suites re-run against migration guard 14: `pg_ledger_pg` 22 passed,
  `pg_checkpoints_pg` 10 passed, `checkpoint_runtime_http_pg` 1 passed.
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass. `make gate`: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge. CI does not run the PostgreSQL tests against a synchronous standby.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
