# Cryptographic Trust Layer, PR 1.1: registry, format, reference implementation and shared vectors (2026-12-19)

## Scope

Phase 1, PR 1.1 of `docs/security/POST_QUANTUM_MIGRATION_ROADMAP.md`. Adds the format and the Python reference
implementation with shared vectors. No existing artifact, verifier or ledger behaviour changes.

- `docs/security/CRYPTO_TRUST_FORMAT.md`: envelope, signed message, trust file, verification order, refusal reasons.
- `contracts/crypto-trust/registry.json`: domains, purposes and profiles (the contract).
- `contracts/crypto-trust/vectors.json`: 48 shared cases. Positive cases for every purpose and a second issuer; one
  or more negative cases for every refusal reason.
- `python/aigov_py/crypto_trust.py`: reference signer and verifier. Reuses the primitives in `hybrid_export.py`.
- `python/aigov_py/hybrid_export.py`: refactor only. The Ed25519 and ML-DSA-65 operations move into named helpers
  (`ed25519_sign`, `ed25519_verify`, `ml_dsa_65_sign`, `ml_dsa_65_verify`). Failure messages are unchanged.
- `scripts/crypto-trust/generate_vectors.py`: writes the vectors. Expected verdicts are hand-written; the reference
  verifier must agree or generation stops.
- `python/tests/test_crypto_trust_reference.py`: 66 tests, including every shared vector.
- `.github/workflows/hybrid-crypto.yml`: the new module, generator and test are added to the lint, format and test lists.

## Security invariants covered

Each invariant has at least one regression test.

- Registry parity: embedded registry equals the JSON contract.
- Unknown profile and disallowed profile are refused before any signature check.
- Trust file refuses unknown fields, unknown profiles and unknown purposes.
- A valid Ed25519 signature alone is never accepted; a missing ML-DSA-65 signature is refused.
- Cross-purpose and cross-domain signatures do not verify, including a hybrid-audit-export signature relabelled as a
  policy bundle.
- Signing refuses a key that is out of scope for the purpose, or not trusted for the issuer and profile.
- Policy-bundle digest and payload digest are bound; changing either is refused.
- Key not yet active, expired and revoked are refused; signature expiry and future creation are refused.
- Expiry at or before creation is malformed; signer labels are printable ASCII, 1 to 256 characters.
- Non-canonical base64, non-canonical timestamps (offset, fraction, lowercase Z, leap second, non-ASCII digits) are refused.
- Payload numbers follow the export rules (no floats, integers within the 64-bit range).
- Shared primitives are the hybrid-export primitives (identity checked in a test).

## Review corrections (second commit on this branch)

A review of the reference against the approved design found and fixed these before PR 1.2:

- Key validity was evaluated at verification time. It is now evaluated at `created_at_utc`. Evidence created while a key was valid stays valid after the key expires or is revoked; an envelope created before a key was active is refused even when verified later.
- A signature slot the profile does not define is now `malformed`, not `signature_missing`.
- Two keys of one issuer sharing a component key is now refused at load time.
- A non-string `signer`, `profile` or purpose raised `TypeError` instead of a verdict. Fixed.
- A signer-side expired key is reported as `key_expired`, not `key_not_yet_active`.
- New vectors: `ed25519_malleable_s_plus_l`, `signed_by_other_key`, `ok_payload_control_and_unicode`, `extra_signature_slot`, `ok_created_before_revocation`, `created_before_key_active`.

## Test results (this PR head)

- `python/.venv/bin/python -m pytest` on the new suite and the four existing hybrid suites, with the Rust helper
  binary built from this branch (`AIGOV_HYBRID_RUST_BIN` set): 92 passed, 0 skipped. Both interoperability
  directions ran.
- Without the Rust binary: 90 passed, 2 skipped (the two interop tests, as on staging).
- `ruff check` and `ruff format --check` with `--target-version py311` on every file in the workflow lists: pass.
- `scripts/validate_docs_links.py`: pass.
- `make gate`: pass.
- `cargo`: no Rust source changed in this PR. The Rust helper binary was built to run the interop tests.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

- Shared vectors are checked by the reference verifier at generation time, and by the test suite on every run.
- Regeneration is not byte-reproducible: ML-DSA-65 signing is randomized. Verified: two regenerations differ only in
  signature bytes. The committed file is the authority.
- The Rust verifier is in PR 1.2 (stacked on this branch) and passes the same 48 vectors.
  Until that merges, the vectors are checked by Python only.
- The format is not yet verified by a second implementation. PR 1.2 is the first independent check.
- The trust file for existing deployments is not defined here. Migration is Phase 2 (PR 2.1), with no silent fallback.
- The reference signer accepts test seeds as bytes. Production key handling (KMS-backed keys, purpose-scoped keys) is
  outside this PR and must not use these helpers with operator seeds until the Phase 2 migration.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
