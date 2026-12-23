# Phase 3 closure: cryptographic ledger and evidence integrity (2026-12-23)

## Status

Phase 3 steps 1 to 9 are implemented, merged into `staging`, and tested locally and in CI. **Independent anchoring is not
validated.** The witness is a prototype. Its independence depends on a deployment that is outside this repository and that
has not been done. Do not describe the ledger as independently anchored until that deployment is validated.

## Merged commits on staging (SHA: scope)

| Step | PR | Merge SHA | Scope |
|---|---|---|---|
| Phase 2 closure | #684 | a97f3196 | legacy policy loader refuses outside dev; consolidated security review |
| 1 | #685 | 3ea99f56 | hybrid-signed ledger checkpoints; fork and truncation detection |
| 2 | #688 | 7420b9bd | witness anchoring of checkpoints (prototype witness) |
| 3 | #690 | 602835c2 | verifiable historical registry snapshots; history cannot be rewritten |
| 4 | #691 | 7dc8bf1e | witnessed state heads; simultaneous ledger and registry rollback |
| 5 | #692 | 82cdfbeb | hybrid-signed evidence manifests |
| 6 | #693 | adf967ac | portable offline verifier (`evidence_verify_offline`) |
| 7 | this PR | (see PR) | historical verification after expiry and rotation; covered by tests in #692, #693 and this PR |
| 8 | #694 | 272091f1 | backward-compatible genesis checkpoints for existing ledgers |
| 9 | #695 | c1988a46 | Python reference and shared vectors; adversarial mutation tests |

## Guarantees delivered (with the test that enforces each)

- Checkpoints commit to a ledger's record count and head. Truncation, rewrite, replay, reordering, forks, and forged or
  mis-scoped signatures are refused (`rust/tests/ledger_checkpoint.rs`).
- A witness signs anchors and state heads under its own purpose. The operator and administrator keys cannot sign them
  (`ledger_anchor.rs`, `state_head.rs` tests). A simultaneous rollback of the ledger and the registry is refused, because the
  witnessed heads keep the longer state (`state_head.rs` tests).
- Registry snapshots keep history: keys cannot be removed, and their windows, purposes, tenants and revocations cannot be
  rewritten (`rust/tests/registry_snapshot.rs`).
- Manifests bind evidence bytes, policy revisions, a checkpoint and the trust state under one hybrid signature. Altered,
  missing or extra evidence is refused (`rust/tests/evidence_manifest.rs`).
- Offline verification needs only files. It states what it does not check (`rust/tests/evidence_verify_offline.rs`).
- Existing ledgers are migrated without changing a byte (`rust/tests/checkpoint_migration.rs`).
- Rust and Python agree on 21 shared vectors; every single-field mutation of an accepted artifact is refused by both
  (`contracts/phase3/vectors.json`, `rust/tests/phase3_vectors.rs`, `python/tests/test_phase3_chain_vectors.py`).

## Historical verification (step 7)

A manifest or snapshot judged at its own key time stays valid after the key is later revoked or expires. Judged now, the same
artifact is refused (`key_revoked`, `key_expired`). A rotated-out key cannot sign a manifest that is accepted now.

## Trust assumptions

1. The witness log and the witness key are held outside the ledger administrator's control. The code does not enforce this.
2. The administrator root for registry snapshots is trusted. A party controlling it can sign a bad snapshot; every such change
   is signed, ordered and visible, but not prevented.
3. The verifier's trust roots and its verification time come from a source it trusts.
4. The migration checkpoint commits to the existing ledger as it stood; it does not prove the earlier history was honest.
5. The ledger's own hash chain is assumed to be produced by the existing store, which is not changed by Phase 3.

## Residual risks

- **Independent anchoring is not validated.** This is the main open item. A rollback of both the ledger and every witness log
  would not be detected by this code.
- Witness heads are written at intervals. A rollback to a point after the last witnessed head is undetected until the next one.
- Interop runs one way: Python generates the shared vectors and Rust verifies them. Rust-generated Phase 3 artifacts are not
  verified by Python.
- Mutation coverage is single-field and top-level. Multiple simultaneous mutations and fuzzing are not covered.
- The Python reference takes record hashes; ledger file parsing is Rust-only.
- PostgreSQL-backed ledgers are not covered by the Phase 3 chain checks, which are file- and value-based.

## Required before independent anchoring can be claimed

1. A witness deployed by a party that does not administer the ledger, with its own credentials and storage.
2. Validation that the ledger administrator cannot write to the witness log or use the witness key.
3. A drill that rolls back the ledger and the registry, and shows the witness refuses.

## Test results (this PR head)

- `cargo test --locked`: 739 passed, 0 failed, 50 ignored (738 at step 9, plus the expiry and rotation test).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- `make gate`: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review. The Phase 3 claim is limited as stated above; independent anchoring must not be claimed.

Reviewer: pending.
