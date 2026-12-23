# Phase 3, step 1: hybrid-signed ledger checkpoints (2026-12-23)

## Scope

Phase 3 step 1 of the cryptographic ledger and evidence integrity plan (see `docs/security/POST_QUANTUM_MIGRATION_ROADMAP.md`).
A checkpoint commits to a ledger's verified hash chain at one point and is signed with the existing hybrid trust layer. The
ledger record format and the append path are unchanged.

- `rust/src/ledger_checkpoint.rs`: payload (`aigov.ledger_checkpoint.v2`), signing through `sign_envelope`
  (purpose `ledger_checkpoint`, profile `hybrid-v1`), chain verification, fork detection.
- `rust/src/audit_store.rs`: `chain_snapshot` (verifies the chain first, then returns record count and head),
  `encode_stored_record_line` (tooling and tests), `genesis_hash`.
- `rust/tests/ledger_checkpoint.rs`: 16 tests.

## What a checkpoint binds

Payload fields: `ledger_id`, `sequence`, `record_count`, `chain_head`, `previous_checkpoint_sha256`. The envelope signs the
payload digest with both Ed25519 and ML-DSA-65 under the `ledger_checkpoint` domain, and the key must be valid at the
verifier's key time.

## Attacks refused (each has a test)

| Attack | Refusal |
|---|---|
| Truncation or rollback of the ledger below a committed count | `truncation or rollback` |
| Rewrite that keeps the length and re-links the chain | `rewrite`, while the rewritten chain is itself internally valid |
| Replay or reordering of checkpoints | `sequence` / previous-digest link |
| Record count moving backwards in a linked chain | `went backwards` |
| Tampered payload | signature or payload digest refused |
| Key not valid at the verifier key time | `key_not_yet_active` |
| Checkpoint envelope for another purpose | refused |
| Signing with a key not scoped to `ledger_checkpoint` | `no_key_for_purpose` |
| Fork: two chains committing differently at one sequence | `fork` |
| Ledger identifiers with spaces, controls or non-ASCII | refused |

## What this step does not guarantee

- A party that controls the signing keys and the storage can replace the ledger and its checkpoints together. Detecting that
  requires independent anchoring (the next Phase 3 step). This step makes the replacement a visible, signed change, not an
  undetectable one.
- Checkpoints are verified against the ledger as stored. Verification of a checkpoint chain with no ledger present is the
  offline verification step.
- Python reference and interoperability vectors for checkpoints are not in this step.

## Test results

- `cargo test --locked`: 663 passed, 0 failed, 50 ignored (647 on staging plus the 16 new tests).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- `make gate`: pass.
- Clippy with test targets reports lints in existing test files (`tests/common/mod.rs`, `src/policy_config.rs`,
  `src/policy_store.rs`). These are pre-existing, outside this change, and CI's lint gate is `--lib`.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
