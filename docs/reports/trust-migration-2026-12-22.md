# Explicit legacy trust migration to the purpose-scoped trust layer (2026-12-22)

## Scope

Phase 2: explicit migration of legacy trust configurations. The legacy file (`AIGOV_POLICY_TRUST_ED25519_JSON`) lists Ed25519 keys and implies every purpose. The trust layer requires an ML-DSA-65 key for each key, explicit purposes, and an explicit activation time. `python -m aigov_py.trust_migration` produces the v2 file, and nothing is inferred.

- The operator supplies the ML-DSA-65 public key for each legacy Ed25519 key, in a mapping file.
- The operator names the purposes and the activation time. An unknown or repeated purpose is refused.
- A legacy key with no mapping is refused. A mapping entry for a key the legacy file does not list is refused (an orphan could swap a key). A mapping for an issuer the legacy file does not list is refused.
- Retirement and revocation are carried over only when the mapping names them.
- The output file is created exclusively; an existing file is never overwritten. A refusal writes nothing.
- A legacy file is never read as v2. The strict loader refuses a list or any non-object input cleanly.

## Defect found and fixed

The strict v2 loader raised `TypeError` on a non-object document, instead of refusing it as malformed. Fixed in `python/aigov_py/crypto_trust.py`. The Rust loader already refused it.

## Evaluation gate

Status: pass for the local checks below. Repository CI on the merge-group commit is the authority for merge.

- `python/tests/test_trust_migration.py` (11): acceptance; retirement and revocation carried over only when named; purposes missing, repeated or unknown; an unmapped key; an orphaned mapping; an issuer not listed; a non-canonical activation time; a legacy file is not v2; the CLI refuses to overwrite; the CLI writes nothing when refused.
- `python/tests/test_policy_hybrid_interop.py`, including a new end-to-end test: keys from a migrated legacy file sign a bundle that the Rust verifier accepts.
- Python reference and interop suites: 86 passed with both Rust helpers, none skipped.

## Remaining limitations

- The migration is a one-time, operator-run step. It does not re-sign existing bundles; `add_hybrid_record` does that, separately.
- Tenant-scoped trust roots are not implemented: one trust-layer file per deployment.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
