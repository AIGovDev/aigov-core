# Adversarial validation of the Phase 3 chain checks (closure gap 3, 2026-12-23)

## Scope

Closure gap 3: property-style sweeps, structured fuzzing, multi-field mutations, and named coordinated attacks, run against the Phase 3
chain verifiers on the shared vectors from both generators (Python and Rust). A fixed-seed generator keeps every run reproducible.

- `rust/tests/phase3_adversarial.rs`: 12 tests.
  - every nested leaf of every accepted artifact is mutated, one at a time (1,476 mutations in the current run);
  - 120 random multi-field mutations per accepted case (2 to 4 leaves together);
  - 4,000 structured-fuzzing iterations (a leaf, or its parent container, replaced by a random structure with schema-like keys); a replacement
    that leaves the document unchanged is counted as a no-op, not a mutation;
  - named coordinated attacks (cross-tenant substitution, a manifest presented with another ledger's checkpoints, a fork between chains,
    an undone revocation, signature stripping on each envelope, algorithm downgrade on anchors and heads, simultaneous ledger and
    registry rollback, a manifest naming another issuer's key, and an anchor built on a stripped checkpoint envelope).
- Every verifier must refuse every mutated input, and none may panic. A malformed shape in the harness is a refusal, not a panic.

## Verifier faults found and fixed

The sweep found two composition faults. Each verifier was refusing its own inputs correctly, but accepted an artifact it depends on
without checking that artifact's signatures.

1. **Anchor chains and manifests did not verify the checkpoint chain.** They matched the committed checkpoint by payload digest only, so a
   checkpoint envelope with its signature stripped or altered was accepted. Both now verify the presented checkpoint chain (signatures
   and links) before the digest comparison. The anchor chain takes a separate checkpoint trust root, because the witness's trust root
   holds only the witness key.
2. **Manifests and state heads did not verify the snapshot chain.** They compared only the committed head's payload digest, so an earlier
   snapshot (its envelope, its registry) could be altered without detection. Both now verify the presented snapshot chain under the
   administrator root before the comparison.

API changes that follow from these fixes (every caller updated; the offline verifier passes its administrator root):

- `verify_anchor_chain`, `verify_anchor_chain_against`: gain `checkpoint_trust` before `trust`.
- `verify_state_heads`, `verify_state_heads_against`: gain `snapshot_trust` before `now`.
- `verify_manifest`: gains `snapshot_trust` before `now`. Its argument count is 8; `#[allow(clippy::too_many_arguments)]` is set on this one
  function, because each argument is a separate security input. This is the only lint allowance added.

The Python reference (`aigov_py/phase3_chain.py`) makes the same changes, and both generators put the administrator root in the trust
document they use.

## Limits (not claimed beyond these)

- `record_hashes` are not mutated. They are the ledger's own chain output; the file path verifies that chain separately (`chain_snapshot`),
  and a hash list cannot be re-verified without the event bodies. The `_against` functions take that precondition.
- The sweeps cover the shared vectors (accepted cases of both generators). They do not cover the PostgreSQL path, the witness store
  (covered by its own tests), or an adversary who holds signing keys.
- Python has single-field, top-level mutation tests on both files. Nested and multi-field sweeps run in Rust only.
- The fuzzer is a deterministic generator, not a coverage-guided fuzzer. It demonstrates no panic and no acceptance on these inputs; it does not
  demonstrate absence of all panics.
- The coordinated attacks are the named set above; other combinations are not claimed.

## Test results

- `cargo test --locked`: 780 passed, 0 failed, 60 ignored (the 12 adversarial tests and the 4 vector tests are among them, run as part of the suite).
- Python `test_phase3_chain_vectors.py` and `test_crypto_trust_reference.py`: 125 passed.
- `cargo clippy --locked --lib -- -D warnings`: pass (with the one function-level allowance above). `cargo fmt --all --check`: pass. `make gate`: pass.
- Locked `ruff check` and `ruff format --check` on the Phase 3 Python files: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
