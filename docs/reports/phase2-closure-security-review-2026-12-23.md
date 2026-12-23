# Phase 2 closure: consolidated adversarial security review (2026-12-23)

## Scope

Closes Phase 2 (governance policy trust). Reviews the guarantees delivered by the merged Phase 2 PRs, tests the final
staging tree, fixes one defect found in this review, and separates what Phase 2 guarantees from what needs independent
anchoring in Phase 3.

## Merged Phase 2 PRs (merge SHAs on staging)

| PR | Merge SHA | Subject |
|---|---|---|
| #635 | 6f41f2e3 | cryptographic architecture audit and trust-layer design |
| #636 | ac9a5610 | reproducible hybrid benchmarks |
| #637 | 4076b1d6 | trust-layer registry, format, Python reference, vectors |
| #638 | 7f1e4a07 | Rust trust-layer implementation and interop |
| #640 | 62ff6e29 | required checks report on merge-queue groups |
| #641 | be5f8cc1 | staging refuses the unsigned-policy override |
| #666 | 066ccbb8 | staging requires a verified signed bundle; legacy policy never decides outside Dev |
| #668 | c052cc61 | key validity judged at the verifier's clock (squash of 5454007a) |
| #669 | 5aa7d5ba | hybrid-v1 governance bundles in the runtime loader |
| #675 | 39ee01cf | explicit legacy-to-v2 trust migration |
| #676 | c1fa6175 | trusted acceptance time and historical verification |
| #680 | a51f9729 | tenant-bound signing keys in a v3 registry |
| #682 | 21ff4608 | operational key lifecycle with locking and crash recovery |
| #683 | 3dd37121 | historical policy verification command and history threat model |

This PR (legacy loader guard) is merged after #683; its SHA is recorded in the merge.

## Test evidence on the final staging tree (3dd37121, before this PR)

- `cargo build --locked` for the four helper binaries: pass.
- `cargo test --locked` (default): 647 passed, 0 failed, 50 ignored.
- Ignored Rust tests (`cargo test --locked -- --ignored --no-fail-fast`) against a local PostgreSQL 16.14 primary with a
  synchronous standby (`synchronous_standby_names`, verified `sync` in `pg_stat_replication`): 48 passed, 0 failed among
  the executed tests. Two were not executed for environmental reasons and are reported as unexecuted, not passed:
  - `long_ledger_verification_benchmark`: a manual performance benchmark; needs `AIGOV_LEDGER_BENCHMARK_OUT`.
  - `rollback_across_two_volumes_is_refused_and_recovers_from_the_anchor`: needs two volumes on different devices
    (`make two-volume-rollback`); this host has one volume.
- The ledger PostgreSQL suite (`pg_ledger_pg`) passed in this run: its tests need the synchronous standby, which the local
  setup provides. CI's multi-host workflow is a separate environment and is the authority for CI.
- Python smoke list (`python-aigov.yml`): 162 passed, 0 failed, 0 skipped.
- Python trust, hybrid, interoperability, migration and lifecycle suites with every Rust helper built: 185 passed, 0 failed,
  0 skipped.

## Defects found in this review

1. **Alternative loading path (fixed in this PR).** `policy_config::load_for_deployment` read the legacy `AIGOV_POLICY_FILE`
   for any environment. Only the Dev branch of `aigov_api` calls it, so no staging or production request reached it, but the
   protection depended on the caller. The function now refuses every environment except Dev. The unit test that asserted
   the old staging behaviour now asserts the refusal, and its Dev half checks the Dev file name.
2. **Crash consistency and concurrency of key-registry updates (fixed in #682).** Before #682, a crash between the registry
   write and the state write left a registry that could not be operated on, and concurrent rotations or revocations could
   overwrite each other. #682 adds an exclusive per-registry lock and a write-ahead intent. Tests cover the lock, a crash at
   each of the three steps, and an unrecognised registry state.
3. **Historical verification must not rely on signer claims (verified, #676, #683).** Key validity and signature expiry are
   judged at the database-recorded acceptance time. Tests show that a key revoked after acceptance does not invalidate the
   historical answer, and a key revoked before acceptance does refuse it, whatever creation time the signer claimed.
4. **Verification-time override (checked, no defect).** The `--now` option exists only in the historical CLI binary. It sets
   the time for the report's current-authorization answer. The runtime loaders (`policy_store`, `policy_signing`) call the
   clock directly and read no such option, so `--now` cannot change live authorization. The CLI report labels the
   current answer as evaluated at the clock or at an explicit time.
5. **Tenant wildcard privilege (checked, by design, residual).** A key bound to `*` may sign a bundle for any tenant. The
   binding is explicit, and the migration and registration tools require the tenants to be named. Granting `*` is an
   operator decision; it is not refused.
6. **Cross-tenant substitution (checked).** A bundle whose selectors change after signing fails on the digest before scope is
   checked. A key bound to one tenant cannot sign a bundle naming another, a named key cannot sign a wildcard bundle, and a
   bundle naming no tenant is refused. Tests exist in Rust and Python.
7. **Downgrade (checked).** Under `hybrid-v1`, a classical-only bundle is refused and classical records do not count; the
   classical verifier skips hybrid records. Tests exist in Rust and Python.

## Trust assumptions Phase 2 relies on

- The operator controls the registry, the state file, and the trust roots. An operator who replaces both the registry and its
  state file together is not detected (residual).
- The PostgreSQL administrator is not adversarial toward the history. The database clock is correct. The synchronous standby
  acknowledges commits. These are assumptions, not guarantees (see docs/security/POLICY_HISTORY_THREAT_MODEL.md).
- The historical registry snapshot that applied at the acceptance time is archived independently; the report's SHA-256
  identifies it. Registry history is not reconstructed from the database.

## Residual risks that require Phase 3 independent anchoring

- Simultaneous rollback of the registry and its local state file is undetected by Phase 2 controls.
- The database administrator can rewrite the policy history, the acceptance times, or the database clock. Phase 2 detects
  this only through the local statement-level trigger, which an administrator can disable.
- Ledger truncation, replay of old checkpoints, and forks of the ledger are not detected by Phase 2 controls.
- Historical key-registry snapshots are not cryptographically chained or externally anchored.
- Advisory `flock` locking does not serialise processes on different hosts sharing storage.

## What Phase 2 guarantees (completed)

- Governance policy bundles are accepted only from a verified signed bundle outside Dev; the legacy file never decides there.
- Hybrid-v1 requires both Ed25519 and ML-DSA-65 signatures, through the trust layer, and the operator chooses the profile.
- Trust and acceptance decisions use the verifier's clock or the database-recorded acceptance time, never a signer-claimed time.
- Keys are purpose-scoped and tenant-bound; cross-tenant substitution and downgrade are refused.
- Legacy trust migration is explicit and refuses unmapped or orphaned keys.
- Key lifecycle (rotation, revocation) is locked, crash-recoverable and rollback-detecting against the tool's own last write.
- Historical verification is available as a machine-readable command with fail-closed statuses.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the merge-group commit is the authority for merge.

- `cargo test --locked`: 647 passed, 0 failed, 50 ignored (see the ignored-test breakdown above).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- `policy_config` Rust unit tests (including the legacy-loader guard): 16 passed.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
