# Phase 3, step 4: witnessed state heads and detection of simultaneous rollback (2026-12-23)

## Scope

Phase 3 step 4: a witness signs state heads. A state head commits to the ledger's record count and chain head, and to the
snapshot count and the digest of the last registry snapshot. The witness keeps every head, so an administrator who rolls
back the ledger and the snapshot chain together, and re-signs everything consistently, cannot erase the earlier witnessed
state.

- `rust/src/state_head.rs`: payload (`aigov.state_head.v1`), witness signing (purpose `ledger_anchor`), verification of
  witnessed heads against the present ledger and snapshot chain.
- `rust/src/ledger_anchor.rs`: `is_canonical_utc` is now public, so state heads use the same timestamp rules.
- `rust/tests/state_head.rs`: 13 tests.

## Independence

The same trust assumption as step 2 applies: the witness log must be held outside the administrator's control. The code
does not enforce that. **Independent anchoring is not validated.** See `docs/security/LEDGER_ANCHORING_THREAT_MODEL.md`.

## Attacks tested

- Simultaneous rollback of ledger (5 to 3) and snapshot chain (3 to 1), re-signed consistently: refused by the witnessed head
  (`rollback of the ledger`).
- Rollback of the registry alone: refused (`rollback of the registry`).
- Rollback of the ledger alone: refused (`rollback of the ledger`).
- A different snapshot at the witnessed position (fork): refused (`rewrite or fork`).
- A ledger re-linked with a different event at the witnessed position: refused (`rewrite`).
- Replayed or reordered heads, and a repeated head: refused.
- A head whose purpose is changed: refused.
- A head signed by the administrator key: refused (`no_key_for_purpose`).
- Positive: heads verify as both the ledger and the registry grow.

## What this step does not guarantee

- The verifier must have verified the snapshot chain (`verify_snapshot_chain`) and the ledger's checkpoints first. This
  step checks the witnessed heads against both, but does not verify them itself.
- Detection needs a witnessed head that the administrator could not rewrite. Without an independent witness, a complete
  replacement of every record and every head is not detected.
- Heads are written at intervals chosen by the witness. States between heads are not witnessed, so a rollback to a point
  after the last head is undetected until the next head is recorded.
- Python parity for state heads is not in this step.

## Test results

- `cargo test --locked`: 704 passed, 0 failed, 50 ignored (691 at step 3 plus 13 new tests).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- `make gate`: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review. The independence claim must not be made until a separately administered witness is
deployed and validated.

Reviewer: pending.
