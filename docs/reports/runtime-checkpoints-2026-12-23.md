# Runtime wiring of signed checkpoints and independent anchoring (2026-12-23)

## Scope

Closure gap 1, runtime step: the PostgreSQL ledger's evidence ingest handler now records checkpoints and enforces the
independent-anchoring gate. Before this, the checkpoint table, the gate and the verifier existed (PR #699) but nothing called them.

- `rust/src/checkpoint_runtime.rs`: configuration from the environment; the gate (`before_append`), the post-append hook (`after_append`).
- `rust/src/aigov_api.rs`: `AppState` carries an optional runtime. `post_evidence` calls the gate before the append (503 with
  `INDEPENDENT_ANCHOR_REQUIRED` on refusal, nothing written) and the hook after a successful append.
- `rust/src/witness.rs`: `read_records`, a read-only loader for the receipt store (the runtime never repairs the file).

## Configuration (off unless set; any inconsistent value refuses startup)

| Variable | Meaning |
|---|---|
| `AIGOV_LEDGER_CHECKPOINT_INTERVAL` | events between checkpoints; 0 or unset is off |
| `AIGOV_CHECKPOINT_SEED_FILE` | operator checkpoint seeds, two hex lines, mode 0600 (refused otherwise) |
| `AIGOV_CHECKPOINT_TRUST_FILE` | operator public trust; its issuer must be `ops` (the signer's issuer id) |
| `AIGOV_REQUIRE_INDEPENDENT_ANCHOR` | 1 refuses appends once the interval is exceeded without a witnessed checkpoint |
| `AIGOV_WITNESS_TRUST_FILE`, `AIGOV_WITNESS_RECEIPTS_FILE` | the witness trust and its receipt store (read-only here); set together |

## Behaviour

- Gate: with anchoring required, an append is refused when `interval` or more events are unwitnessed. The receipt store is verified
  (`verify_receipts`) before its digests count as witnessed; a store that does not verify refuses (fail closed).
- Hook: after a committed append, a checkpoint is recorded when due. If recording fails, the committed event stands and the failure is
  logged; the gate refuses further growth until a witnessed checkpoint exists, so the failure is not carried forward silently.
- Unconfigured deployments are unchanged (no gate, no hook).

## Tests

- `rust/tests/checkpoint_runtime_http_pg.rs` (PostgreSQL, opt-in): the running service, through the real router. Two events record a
  checkpoint; the third append is refused with 503 and writes nothing; a witness receipt opens the gate; a tampered receipt store
  refuses growth; the next checkpoint's receipt reopens it; the database verifier then accepts both checkpoints against 5 events.
- `rust/tests/checkpoint_runtime_config.rs`: off by default; inconsistent interval and anchoring settings refuse; a seed file readable
  by others refuses; a missing trust file refuses; witness trust and receipts must be set together.

## Results

- `checkpoint_runtime_http_pg`: 1 passed. `pg_checkpoints_pg`: 10 passed. `pg_ledger_pg`: 22 passed. (PostgreSQL primary with a
  synchronous standby.)
- `cargo test --locked` (PostgreSQL variables unset): 773 passed, 0 failed, 61 ignored (the PostgreSQL tests above are among the ignored).
  A run with the PostgreSQL variables set against a database without the schema failed one approval test for that environmental reason
  (not a code change); the run with them unset is the result reported.
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass. `make gate`: pass.

## Limits

- The receipt store must be copied from the witness host to the runtime host; the runtime reads a local file. Retrieval over a network
  is not part of this change.
- The checkpoint signing key is an operator key held by the runtime host. Its custody is an operational matter.
- Verification time is the runtime's clock (`Utc::now()`). The witness and the operator clocks are trusted as stated in the runbook.
- The gate refuses a retry of an already-committed event while anchoring is required and the gate is closed (it returns 503, not the
  stored result). That is the fail-closed choice; it is stated here rather than hidden.
- CI does not run the PostgreSQL tests against a synchronous standby; they are not claimed as CI-validated.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
