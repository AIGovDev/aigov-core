# Trusted acceptance time for historical policy verification (2026-12-22)

## Scope

Phase 2: historical validity. Current authorization uses the verifier's clock. Historical validity must not depend on a
signer-claimed time, so the database records when each policy revision was first accepted.

- Migration `0012_policy_revision_history.sql`: an append-only table of accepted revisions. A trigger refuses every
  UPDATE and DELETE. The time is set by the database (`now()`), not by the application or the signer.
- `policy_anchor`: each accepted revision is recorded in the same transaction as the anchor advance (idempotent).
  `accepted_at(policy_id, revision, digest)` returns the recorded time, or nothing if the revision was never accepted
  under that digest.
- `verify_hybrid_policy_as_of(trust, raw, policy, accepted_at)`: historical verification. Signature expiry and key
  validity are both judged at the recorded acceptance time. The signer's claimed creation time is not used to judge the
  key. A key revoked after acceptance does not invalidate the bundle; a key revoked before acceptance refuses it.
- Current authorization is unchanged: `verify_hybrid_policy` judges keys at the verifier's clock.
- `db.rs` migration-count guard updated from 11 to 12 (the guard exists to force this update).

## Tests

- `rust/tests/policy_history_pg.rs` (PostgreSQL, ignored by default): each accepted revision is recorded once, with the
  database time; advancing the anchor does not rewrite earlier acceptance; a revision is not recorded under another digest;
  the history refuses UPDATE and DELETE.
- `rust/tests/policy_hybrid_profile.rs`: a bundle accepted before a revocation is historically valid; accepted after it is
  refused, even though the envelope claims a creation time before the revocation.

## Evaluation gate

Status: pass for the local checks below. Repository CI on the merge-group commit is the authority for merge.


- Local PostgreSQL 16.14 (throwaway server on 127.0.0.1, disposable databases):
  - `policy_history_pg`: 2 passed, 0 failed.
  - `policy_anchor_pg`: 18 passed, 0 failed.
- `pg_ledger_pg`: NOT verified locally. It refuses to run without a synchronous standby (`synchronous_standby_names`).
  The local server has none. CI's multi-host PostgreSQL workflow provides one; that run is the evidence for this suite.
- `cargo test --locked` (no database): 621 passed, 0 failed, 49 ignored (the ignored tests need PostgreSQL).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.

## Limitations

- The acceptance time is recorded once per revision by the database that accepted it. It is trusted to the same degree as
  the database itself; it is not an independent timestamp authority. An RFC 3161 token over the history row would add an
  external attestation; that is not implemented here.
- Historical verification is a library function. No audit command exposes it yet.
- A revision accepted before this migration has no history row, so historical verification of it is unavailable (it
  fails closed).

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
