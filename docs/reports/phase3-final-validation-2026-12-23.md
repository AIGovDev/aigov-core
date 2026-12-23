# Phase 3 final validation: engineering gaps resolved (2026-12-23)

Supersedes the status in `docs/reports/phase3-closure-2026-12-23.md` for the four engineering gaps. Its guarantee list still
holds; this report records what was added, what was run on the final staging tree, and what remains.

## Status

- Phase 3 engineering gaps 1 to 4 are merged and validated locally and in CI.
- **Independent anchoring is not claimed as operationally achieved.** A witness is implemented, drilled on one machine, and documented.
  Its deployment on a separately administered host is an operational prerequisite that requires separate approval.
- No new Railway services or paid infrastructure were provisioned.

## Merged commits on staging (SHA: PR, scope)

| SHA | PR | Scope |
|---|---|---|
| a97f3196 | #684 | Phase 2 closure: legacy policy loader refuses outside dev; consolidated review |
| 3ea99f56 | #685 | Phase 3 step 1: hybrid-signed ledger checkpoints |
| 7420b9bd | #688 | Phase 3 step 2: witness anchoring of checkpoints |
| 602835c2 | #690 | Phase 3 step 3: verifiable historical registry snapshots |
| 7dc8bf1e | #691 | Phase 3 step 4: witnessed state heads |
| 82cdfbeb | #692 | Phase 3 step 5: hybrid-signed evidence manifests |
| adf967ac | #693 | Phase 3 step 6: portable offline verifier |
| 1fbf313e | #696 | Phase 3 step 7: historical verification across expiry and rotation |
| 272091f1 | #694 | Phase 3 step 8: backward-compatible genesis checkpoints for existing ledgers |
| c1988a46 | #695 | Phase 3 step 9: Python reference, shared vectors, mutation tests |
| 45d7a10d | #698 | Gap 4: independent witness (receipt store, submission, fork and rollback refusal, drill, runbook) |
| 1c17d7de | #699 | Gap 1: signed checkpoints on the PostgreSQL ledger, append gate, DB verifier |
| 6e934f2d | #703 | Gap 1 (runtime): checkpoint and anchoring gate wired into the PostgreSQL ingest handler |
| de7f69c7 | #701 | Gap 2: bidirectional Rust/Python interoperability |
| 4f9765f8 | #704 | Gap 3: adversarial validation; two verifier composition faults fixed |

Final staging head at validation time: `9512081f` (contains all of the above and later unrelated merges).

## Test results on the final staging tree (`9512081f`)

- Default `cargo test --locked --no-fail-fast`: **809 passed, 0 failed, 61 ignored.**
- Ignored tests, all 61, run with the PostgreSQL environment (`AIGOV_TEST_PG_ADMIN_URL`, `AIGOV_TEST_PG_AUTH=1`, `DATABASE_URL` for the
  enterprise test) against a local PostgreSQL 16 primary with a synchronous standby (`sync` in `pg_stat_replication`):
  **61 passed, 0 failed.** Among them:
  - the PostgreSQL ledger suite (`pg_ledger_pg`): 22 passed;
  - signed checkpoints on PostgreSQL (`pg_checkpoints_pg`): 10 passed;
  - the running service's checkpoint gate over HTTP (`checkpoint_runtime_http_pg`): 1 passed;
  - the two-volume policy rollback on two separate APFS devices, run by `scripts/two_volume_rollback.sh` (which created and removed its own disk images): 1 passed;
  - the ledger verification benchmark, with an output path: 1 passed (timings are machine-specific; the run is not a performance claim).
- Python with the Rust helper binaries built (`test_hybrid_export`, `test_hybrid_signature_bitflip`, `test_hybrid_timestamp_vectors`,
  `test_export_integer_range`, `test_crypto_trust_reference`, `test_crypto_trust_interop`, `test_phase3_chain_vectors`, `test_key_lifecycle`):
  **227 passed, 0 skipped.**
- Locked `ruff check` and `ruff format --check` on the workflow's Python file list, from the repository root, under bash: pass.
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass. `make gate`: pass.
- Repository CI is the authority for merge; CI does not run the PostgreSQL tests against a synchronous standby (not claimed as CI-validated).

## Demonstrated guarantees (scope of each claim)

- **Ledger history (file and PostgreSQL):** truncation, rewrite, replay, reordering and forks of checkpoint chains are refused; a
  checkpoint commits to the head it reads under the append lock; a failed signature records nothing.
- **Database administrator tampering (triggers disabled on purpose, local database):** truncation, rewrite, forged checkpoint rows, and
  duplicate sequences are refused or detected by the database verifier.
- **Simultaneous rollback of ledger and registry:** refused by witnessed state heads, when the witnessed heads are available to the verifier.
- **Trust history:** keys cannot be removed; windows, purposes, tenants and recorded revocations cannot be rewritten; historical
  verification at key time is distinct from the current answer.
- **Witness (one machine, one user):** submission authenticated by the operator's signature; fork, rollback, replay, altered receipts, forged
  receipts and signature stripping refused; crash during a write loses only the unacknowledged line; a store that does not verify is never
  extended; the gate refuses unwitnessed growth (fail closed); the runtime refuses an append and writes nothing when the gate is closed.
- **Interoperability:** Python-generated artifacts verified by Rust and Rust-generated artifacts verified by Python, for checkpoints,
  snapshots, anchors (receipt payloads), state heads, manifests and historical verification; canonical SHA-256 of the same probe payloads
  reproduced by both sides.
- **Adversarial (shared vectors, both generators):** every nested leaf of every accepted artifact mutated one at a time; 120 random
  multi-field mutations per case; 4,000 structured fuzzing iterations (no panics, no acceptances; no-op replacements excluded); named
  coordinated attacks refused.

## Faults found by validation and fixed

- Anchor chains and manifests accepted checkpoints by payload digest without verifying their signatures (fixed: they verify the checkpoint chain).
- Manifests and state heads accepted snapshot chains without verifying them (fixed: they verify the snapshot chain under the administrator root).
- Witness signing used a creation time before the key's activation (found by the drill; fixed).
- Submission extended a store without checking it (fixed: the store verifies first).
- The runtime's receipt verification used a clock the test did not match (test fixed; the runtime clock is authoritative).

## Remaining operational prerequisites (not performed, require separate approval)

1. A witness host and account controlled by a party other than the ledger administrator, with recorded evidence.
2. Evidence that the ledger administrator has no write access to the witness host, its receipt store, or its seed file.
3. A rollback and tampering drill run on the deployed witness (not the local drill), with results reviewed.
4. Backup of the receipt store to storage the operator cannot write to, and a tested restore.
5. Synchronisation of the receipt store to the runtime host (the runtime reads a local copy; no network retrieval is implemented).

## Security limitations (what is not claimed)

- Independent anchoring is not operationally established. A rollback of the ledger together with every witness log that is reachable by the
  administrator is not detected.
- The fuzzer is deterministic and not coverage-guided. No claim of absence of all panics or of all accepted malformed inputs.
- The sweeps cover the shared vectors. The PostgreSQL path, the runtime, and the witness store are tested by their own suites, not by the sweeps.
- An adversary who holds signing keys (operator, administrator, witness) can produce artifacts the verifiers accept under those keys.
- Record hashes are the ledger's own chain; their chain property is verified on the file path and by the PostgreSQL verifier, not by the
  composed `_against` functions.
- Python has single-field top-level mutation tests; nested and multi-field sweeps are Rust-only.
- `verify_manifest` carries one function-level `#[allow(clippy::too_many_arguments)]` (eight security inputs; reason in code).

## Evaluation gate

Status: pass for the local checks above on `9512081f`. Repository CI on each PR head was the authority for merge.

## Human approval gate

Status: pending maintainer review. The independent-anchoring claim must not be made until the prerequisites above are done and checked.

Reviewer: pending.
