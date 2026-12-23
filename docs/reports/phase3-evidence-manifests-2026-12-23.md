# Phase 3, step 5: hybrid-signed evidence manifests (2026-12-23)

## Scope

Phase 3 step 5: a manifest binds, under one hybrid signature (purpose `evidence_manifest`, domain `aigov.evidence_manifest.v1`):
the evidence items by name and SHA-256 of their bytes; the policy revisions in force; one ledger checkpoint, by its payload
digest; and the trust state, as the registry snapshot count and the digest of the last snapshot.

- `rust/src/evidence_manifest.rs`: payload (`aigov.evidence_manifest.v2`), signing, verification.
- `rust/tests/evidence_manifest.rs`: 12 tests.

Verification needs the evidence bytes, the checkpoint chain and the snapshot chain. It does not need a database or a runtime,
which is the basis for offline verification (step 6, not in this PR).

## Attacks tested

- Altered evidence bytes: refused (`altered`).
- Missing or extra evidence item: refused.
- Checkpoint not in the presented chain: refused.
- Manifest committing to more snapshots than the chain holds: refused (`rollback of the registry`).
- Tampered policy revision: signature refused.
- Operator key used to sign a manifest: refused (`no_key_for_purpose`).
- Historical (step 7 behaviour): a manifest judged at its key time before a later revocation stays valid; judged now it is refused (`key_revoked`).

## What this step does not guarantee

- The manifest does not prove the policy revisions are the ones the database recorded. That needs the anchored policy history
  (Phase 2) to be checked alongside the manifest.
- The checkpoint and snapshot chains must be verified by the caller first.
- Python parity and shared vectors for manifests are not in this PR.

## Test results

- `cargo test --locked`: 716 passed, 0 failed, 50 ignored (704 at step 4 plus 12 new tests).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- `make gate`: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
