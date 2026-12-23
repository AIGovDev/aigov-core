# Phase 3, step 3: verifiable historical key-registry snapshots (2026-12-23)

## Scope

Phase 3 step 3: the registry administrator signs a snapshot of the whole trust document, under purpose `registry_snapshot`
and a key that sits in the administrator's own root, outside the registry it snapshots. Snapshots form a chain. Stacked on
step 2 (`pqc/phase3-independent-anchor`).

- `contracts/crypto-trust/registry.json`, `rust/src/crypto_trust.rs`, `python/aigov_py/crypto_trust.py`: new purpose
  `registry_snapshot` (domain `aigov.registry_snapshot.v1`). The three copies agree; the parity tests check this.
- `rust/src/registry_snapshot.rs`: snapshot payload (commits to the canonical SHA-256 of the registry, with issuer and key
  counts), signing, chain verification, history-preservation check, historical trust store, chain-extension check.
- `rust/tests/registry_snapshot.rs`: 15 tests.
- `docs/security/CRYPTO_TRUST_FORMAT.md`: the purpose list is updated for step 2 and this step's purposes are listed there.

## Rules that keep history intact

Each step of the chain must keep every earlier key:

- a key may not be removed once registered (retirement is a revocation, not a deletion);
- a key's profile, purposes, tenants and activation window may not change;
- a recorded revocation or expiry may not be removed or moved. A revocation recorded later on an active key is allowed.

## Historical answer versus current answer

An envelope signed on 2029-03-01 is judged against the snapshot in force at its own key time: valid. The same envelope judged
now, against the current registry, is refused (`key_revoked`). The test `historical_and_current_answers_differ_once_a_key_is_revoked`
shows both.

## Attacks tested

- Registry altered after it was snapshotted: refused (digest mismatch).
- Key removed from history, revocation undone, revocation moved, purpose widened: each refused.
- Registry that is not a valid trust document: not snapshotted.
- Broken link or sequence: refused.
- A registry key used to sign a snapshot: refused (`no_key_for_purpose`).
- Snapshot chain that shrinks or forks: refused by the extension check.

## What this step does not guarantee

- A party who controls the administrator root can sign a bad snapshot. Every such change is signed, ordered and visible, but
  not prevented. The administrator root is a trust assumption.
- A rollback of the snapshot chain itself is detected only by a verifier that stored an earlier head, or by anchoring the
  snapshot head with an independent witness. Step 2 provides the witness mechanism, but this step does not yet anchor the
  snapshot head. That is step 4.
- Python parity for snapshots is not in this step.

## Test results

- `cargo test --locked`: 691 passed, 0 failed, 50 ignored (676 at step 2 plus 15 new tests).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- `make gate`: pass.
- Python: `tests/test_crypto_trust_reference.py`, `tests/test_crypto_trust_interop.py`, `tests/test_hybrid_export.py`:
  124 passed, 0 skipped, with the Rust helper binaries.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
