# Phase 3, step 8: backward-compatible migration of existing ledgers (2026-12-23)

## Scope

Phase 3 step 8: an existing ledger, written before checkpoints, gains a signed genesis checkpoint at its current head. The
ledger itself is not changed. Legacy evidence is referenced by its exact bytes, not re-signed.

- `rust/src/checkpoint_migration.rs`: `migrate_ledger` reads the ledger, writes one genesis checkpoint (sequence 0), verifies
  it, and returns it. It refuses if a checkpoint chain already exists, or if the ledger's own chain does not verify.
- `rust/tests/checkpoint_migration.rs`: 6 tests.

This module is distinct from the existing `ledger_migration` (import of a file ledger into the database). That module is
not changed. The name `checkpoint_migration` was chosen to avoid the clash.

## Backward compatibility

- The ledger file is read only. A test compares its SHA-256 before and after.
- The ledger format and `verify_chain` are unchanged.
- Ledgers that are not migrated are unaffected: no checkpoint is required for existing reads.
- After migration the ledger can keep growing. The genesis checkpoint still verifies over its prefix, and a checkpoint
  sequence 1 extends the chain from it.
- Legacy evidence (for example, an existing hybrid audit export) is not re-signed. A manifest records its exact bytes'
  SHA-256; altered bytes are refused. The export's own verifier still applies to it.

## Attacks and failure modes tested

- A second migration on a ledger that already has a chain: refused.
- A corrupted ledger: refused before any checkpoint is written.
- An empty legacy ledger: migrates to a genesis checkpoint at count zero.
- Legacy evidence altered after it was referenced: manifest refused.

## What this step does not guarantee

- The migration checkpoint is only as trustworthy as the operator's key and the time it was made. Migration does not prove the
  pre-migration history was honest; it commits to it as it stood. Anchoring (step 2) is what detects later rewriting.
- Legacy evidence keeps the trust of its original signature. It is not upgraded to the hybrid profile by this step.

## Test results

- `cargo test --locked`: 736 passed, 0 failed, 50 ignored (726 at step 6, plus 6 migration tests and the 4 shared guard tests
  that each test binary includes).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- `make gate`: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
