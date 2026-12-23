# PostgreSQL integration of signed ledger checkpoints (2026-12-23)

## Scope

Closure gap 1 of Phase 3: checkpoints on the database-authoritative ledger, not only on the file ledger.

- `rust/migrations/0013_ledger_checkpoints.sql`: an append-only `ledger_checkpoints` table (update, delete and truncate refused by
  trigger, like `ledger_events`). Migration count guard raised to 13 (`rust/src/db.rs`).
- `rust/src/pg_checkpoints.rs`:
  - `checkpoint_if_due`: reads the tenant head under the same `FOR UPDATE` lock that serialises appends, reads the latest checkpoint,
    builds and signs a new checkpoint, and inserts it, all in one transaction. A signing failure rolls back the whole transaction.
  - `append_gate`: when independent anchoring is required, refuses an append once `interval` or more events are unwitnessed. The
    caller supplies the set of witnessed checkpoint digests.
  - `verify_db_checkpoints`: checks the checkpoint links and signatures under the operator trust root, each committed record count
    and head against `ledger_events`, and the ledger's own chain (`verify_chain`). No checkpoints is a valid, unchanged ledger.
- `rust/tests/pg_checkpoints_pg.rs`: 10 PostgreSQL tests (opt-in, `--ignored`).

## Runtime integration: what is and is not done

The checkpoint, gate and verifier are integrated with the database transaction model (lock, append-only storage, same
transaction). **The request handler is not yet wired to call them.** The handler in `aigov_api.rs` appends through
`pg_ledger::append_stamped`; calling `checkpoint_if_due` after a successful append and `append_gate` before one is the next step.
It needs the witness receipt set (`witness.rs`), which is in PR #698 and not yet on staging, so it is deliberately not stacked here.
This is stated as open, not claimed.

## Demonstrated against a real PostgreSQL database (local primary, synchronous standby)

- Checkpoints follow appends at the configured interval and verify against the database (2 checkpoints, 6 events).
- No checkpoint before the interval; no duplicate checkpoint without new events.
- A signing refusal inside the transaction records nothing and consumes no sequence number.
- Concurrency: three hosts append and checkpoint concurrently. Every landed append is in the ledger, sequences are contiguous, and
  the verifier passes. Run twice, both passed.
- Database administrator tampering (triggers disabled on purpose):
  - truncation (last event deleted, head moved back) is refused;
  - rewrite of an event's JSON is refused;
  - a forged checkpoint row signed by a key the operator trust does not contain is refused at the signature check (`kid_mismatch`);
  - a duplicate sequence row is refused by the primary key.
- Append-only: normal `DELETE`, `UPDATE` and `TRUNCATE` on `ledger_checkpoints` are refused.
- The gate refuses growth past the interval until a checkpoint is witnessed, then allows it (fail closed).
- Backward compatibility: a ledger with no checkpoints verifies unchanged; the existing PostgreSQL ledger suite passes (22 of 22).

## Trust model (stated plainly)

- A database administrator who can disable triggers can rewrite rows. The database alone does not prevent this. The checkpoint
  chain and the witness receipts make the rewrite visible to anyone holding a receipt. Without an independent witness, a
  complete replacement of the database and its checkpoints is not detected.
- Checkpoint signing keys are operator keys. Their custody is an operational matter, outside this change.

## Test results

- `cargo test --locked`: 743 passed, 0 failed, 60 ignored (the 10 new PostgreSQL tests are among the ignored, and were run
  separately against the local database, as above).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass. `make gate`: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge. CI does not run the
PostgreSQL tests against a synchronous standby; they are not claimed as CI-validated.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
