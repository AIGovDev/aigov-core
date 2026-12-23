# Independent witness architecture (2026-12-23)

## Scope

Closure item 4 of Phase 3: an independently deployable witness component, separate credentials and trust roots, append-only
receipt storage, authenticated submission and retrieval, fork and rollback detection, portable receipts, failure and recovery
semantics, fail-closed use, an operator runbook, and an end-to-end drill.

- `rust/src/witness.rs`: append-only receipt store (fsync, ledger file lock); authenticated submission (the operator's checkpoint
  signature, checked under the operator trust root); fork, rollback, replay and record-count refusal; a store that verifies its
  own receipts before it extends them; recovery of an unacknowledged partial last line; portable receipt verification; the
  fail-closed gate `require_witnessed`.
- `rust/src/bin/witness_once.rs`: the witness command (`submit`, `verify`, `require`). Seed files must be owner-only.
- `rust/tests/witness_store.rs`: 15 tests (issuance, idempotence, fork, rollback, replay, untrusted key, key separation, crash
  recovery, corruption, tamper, stripping and downgrade, the gate).
- `rust/tests/witness_drill.rs`: 4 drill tests over the built binary, with separate hosts, seeds and trust roots.
- `docs/operations/witness-runbook.md`: roles, host requirements, operations, failure and recovery, and the prerequisites.

## Bugs found while building (fixed)

1. Witness signing used a creation time before the witness key's activation date, so every receipt would have been refused.
   Found by the drill; fixed by using the witnessing time.
2. Submission extended a store without checking it. A receipt altered on disk would have been carried forward. Now the store
   must verify before any submission.

## Demonstrated (local, one machine)

- Honest submission produces receipts that verify from their contents alone.
- Rollback, replay, fork, and a store altered on disk are refused, and a refused submission writes nothing.
- A receipt forged with operator seeds is refused; a checkpoint signed by the witness key is refused.
- Signature stripping and profile downgrade are refused.
- A crash during a write loses only the unacknowledged line.
- A seed file readable by others is refused before anything is issued.
- The gate refuses an unwitnessed checkpoint (fail closed).

## Not demonstrated

- That the ledger administrator cannot reach the witness host, store, or seed. Local tests run as one user on one machine.
- Network transport. Submission and retrieval are file-based here; a network service is not part of this change.
- Key rotation of the witness during operation (the runbook describes it; it is not tested).
- Concurrent submissions from two hosts to one store (the lock is local to one filesystem).

## Test results

- `cargo test --locked --test witness_store --test witness_drill`: 15 and 8 passed (the drill binary also includes the shared guard tests).
- See the PR for the full suite.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review. External deployment of the witness is an operational prerequisite requiring separate approval.

Reviewer: pending.
