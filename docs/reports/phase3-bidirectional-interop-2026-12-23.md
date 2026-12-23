# Bidirectional Rust/Python interoperability for Phase 3 artifacts (2026-12-23)

## Scope

Closure gap 2 of Phase 3. Interop now runs in both directions, for checkpoints, registry snapshots, witness receipts (anchors),
state heads, evidence manifests and historical verification, and it covers canonical representations.

- `contracts/phase3/vectors.json` (Python-generated, 23 cases) and `contracts/phase3/rust_vectors.json` (Rust-generated, 16 cases).
  Each case carries an expected verdict written before verification. Each file carries canonical probes: the SHA-256 of canonical
  payloads, recorded by the generator.
- `rust/src/bin/phase3_emit_vectors.rs`: the Rust generator. It signs with the Rust signers.
- `scripts/phase3/generate_phase3_vectors.py`: the Python generator. It checks every expectation with the Python reference before writing.
- `python/tests/test_phase3_chain_vectors.py`: the Python reference checks both files. Canonical probes from both files are reproduced.
- `rust/tests/phase3_vectors.rs`: the Rust verifiers check both files. Canonical probes from both files are reproduced.

## Directions

- Python-generated artifacts verified by Rust: the 23 cases in `vectors.json`, and the canonical probes.
- Rust-generated artifacts verified by Python: the 16 cases in `rust_vectors.json`, and its canonical probes.
- Both implementations reject the same tampered inputs, for both generators' artifacts (the mutation tests run on both files).

## Rejections covered, by name

Substitution (a checkpoint from another ledger), signature stripping (ML-DSA-65 slot removed), algorithm downgrade (a profile
the registry does not define), rewrite, truncation, rollback of the ledger, rollback of the registry, altered and missing evidence,
removed key history, and historical verification (a key revoked later is accepted at its key time and refused when judged now).

## What the interop does not cover

- Witness receipts are covered through their anchor payloads (the same schema). Receipt-store behaviour (fork, rollback of the
  store, recovery) is tested only in Rust (`witness_store`, `witness_drill`).
- Ledger file parsing and PostgreSQL verification are Rust-only. The Python reference takes record hashes.
- The Rust emitter uses its own test keys (its own labels); the two generators do not share keys. Each file carries its own trust roots.
- Mutation coverage is still single-field and top-level.

## Test results

- Python: `test_phase3_chain_vectors.py`: 57 passed (both files, all probes, all mutations).
- Rust: `phase3_vectors`: 4 passed (both files, all probes, all mutations).
- `cargo test --locked` (full): 741 passed, 0 failed, 50 ignored.
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass. `make gate`: pass.
- Locked `ruff check` and `ruff format --check` on the workflow's Python file list, run from the repository root under bash: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
