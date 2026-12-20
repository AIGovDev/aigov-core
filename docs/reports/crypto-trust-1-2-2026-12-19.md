# Cryptographic Trust Layer, PR 1.2: Rust implementation, bidirectional interop and benchmarks (2026-12-19)

## Scope

Phase 1, PR 1.2 of `docs/security/POST_QUANTUM_MIGRATION_ROADMAP.md`. Stacked on PR 1.1 (`feat/crypto-trust-1-1-registry-reference`).

- `rust/src/crypto_trust.rs`: Rust verifier and purpose-scoped signer. Mirrors `python/aigov_py/crypto_trust.py` step for step (same check order, same reason strings).
- `rust/src/hybrid_export_signing.rs`: refactor only. Strict Ed25519 verification (`ed25519_verify_strict`) and ML-DSA-65 verification (`ml_dsa_65_verify`) extracted as shared helpers. Failure messages unchanged. The existing hybrid tests pass unchanged.
- `rust/src/bin/crypto_trust_once.rs`: interop helper used by the Python test suite (`verify` and `sign` subcommands).
- `rust/tests/crypto_trust_vectors.rs`: all 48 shared vectors, the registry parity check, and a check that every refusal reason has a vector.
- `rust/tests/crypto_trust_invariants.rs`: round trip, scoped signing, revocation at creation time, cross-purpose substitution, algorithm confusion, key substitution, trust-file strictness, canonical digest pinned to the Python value, payload number rules.
- `python/tests/test_crypto_trust_interop.py`: 48 vectors through the Rust binary; Python-signed envelope verified in Rust; Rust-signed envelope verified in Python; Rust refuses to sign out of scope.
- `rust/examples/crypto_trust_bench.rs` and `benchmarks/crypto/python/bench_crypto_trust.py`: same fixture, fixed seeds. Results in `benchmarks/crypto/results/`.
- `.github/workflows/hybrid-crypto.yml`: the new Rust tests, the helper binary, the interop tests and the benchmark script are in CI lint, format, and test lists.

## Primitives and dependencies

No new cryptographic code and no new dependency. Ed25519 is `ed25519-dalek` with `verify_strict`; ML-DSA-65 is `aws-lc-rs` (`=1.19.0`, FIPS 204); canonical JSON and SHA-256 are the existing `canonical_json` module. `Cargo.lock` is unchanged.

## Changes to the Python reference found in review (before this PR)

Listed in `docs/reports/crypto-trust-1-1-2026-12-19.md`. Summary: key validity evaluated at creation time (not verification time); undefined signature slots reported as malformed; duplicate component keys refused; non-string fields no longer raise `TypeError`.

## Canonicalization divergence found during the Rust port

`require_canonical_timestamp` in the existing `policy_signing` module trims its input. A leading space in `created_at_utc` is accepted there and refused by the Python reference. The Rust trust module therefore has its own strict byte-level timestamp check. The vector `created_with_space` pins the behaviour in both languages.

## Test results (this PR head)

| Check | Result |
|---|---|
| `cargo test --locked` (full crate) | 597 passed, 0 failed, 47 ignored (PostgreSQL-gated, as on staging) |
| `cargo test --locked --test crypto_trust_vectors --test crypto_trust_invariants` | 13 passed |
| `cargo clippy --locked --lib -- -D warnings` | pass |
| `cargo fmt --all --check` | pass |
| Python reference suite (`test_crypto_trust_reference.py`) | 66 passed |
| Bidirectional interop, Rust binary built from this head (`test_crypto_trust_interop.py`) | 51 passed |
| Existing hybrid suites with the Rust binary (`test_hybrid_*`, `test_export_integer_range.py`) | 92 total, all passed |
| Ruff check and format check, `--target-version py311` | pass |

Mutation check: reintroducing verification-time key validity makes `created_before_key_active` fail with `expected key_not_yet_active, got ok`. The vectors detect the regression; the file was restored.

## Benchmarks (indicative, one machine: Apple silicon, macOS, release build, 200 iterations, microseconds)

| Language | Operation | Median | p95 |
|---|---|---|---|
| Rust | sign_envelope (includes self-verify) | 198.5 | 288.8 |
| Rust | verify_envelope | 55.0 | 64.9 |
| Python 3.11 | sign_envelope (includes self-verify) | 1298.4 | 1627.7 |
| Python 3.11 | verify_envelope | 537.0 | 552.6 |

Envelope size as JSON: 5110 bytes (Rust run), 5138 bytes (Python run). The Python figures include Python-side canonicalization, so they are not a measure of the primitives alone. These are measurements on one machine, not capacity claims.

## Deviations from the roadmap's PR boundaries (disclosed)

- The Python reference verifier was in PR 1.1, not PR 1.3, so PR 1.3 as a separate PR is not needed for the reference itself. PR 1.1 was given the Python verifier, which the roadmap placed in PR 1.3.
- The roadmap names `rust/src/crypto_trust/` (a directory) and `python/aigov_py/crypto_trust/` (a package). Both are single modules here. Splitting them is a refactor the roadmap does not require.
- The vector count is 48, not the 42 in the original PR 1.1 description. The six added cases are the review corrections listed in the PR 1.1 report.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

- Rust and Python return identical verdicts and reason codes on all 48 shared vectors (I-5).
- Registry parity: the embedded Rust and Python registries equal `contracts/crypto-trust/registry.json` (tests in both languages).
- Canonicalization: the same canonical bytes and digests in both languages for control characters, non-ASCII, DEL, and the strict timestamp forms (I-6).
- Shared primitives: the hybrid verifier and the trust verifier call the same Ed25519 and ML-DSA-65 helpers.
- Legacy verifiers and their golden vectors are not changed. Existing hybrid suites pass unchanged.

## Security invariants covered (trust layer section 8)

- I-1 domain: every signed message begins with exactly one registry domain. Cross-purpose substitution tested in both languages.
- I-2 verified only when every required signature verifies: missing, bit-flipped, swapped, and non-canonical slots tested; Ed25519 malleability (S+L) refused by `verify_strict`.
- I-3 no unlisted profile, algorithm or purpose: algorithm-confusion and unknown-profile tests; disallowed profile refused.
- I-4 keys scoped to purposes: refused at verification and at signing.
- I-5 identical verdicts: 48 vectors, both languages, plus the CLI in both directions.
- I-6 canonical rules identical: vectors plus a pinned digest.
- I-7 failed verification writes no state: the verifier is a pure function; there is no I/O in `verify_envelope`.

## Remaining risks

- The layer is not used by any production path. Legacy verifiers do not call it (roadmap requirement). This PR adds no runtime behaviour.
- Creation times are not anchored. Revocation applies to envelopes whose `created_at_utc` is at or after the revocation time, so a signer who backdates a forged envelope before a revocation would not be refused by this layer alone. Mitigation is anchoring in Phase 4 (RFC 3161 or the PostgreSQL anchor), not implemented here.
- Only one profile exists (`hybrid-v1`). Adding a profile requires code in both languages and new vectors.
- The helper binary and the interop tests run in CI only if the `hybrid-crypto` workflow runs on the PR path; this is the same workflow that already covers hybrid interop.
- Results are measured on one machine.

## Phase 2 readiness

Not started, by instruction: the new profile is not activated for any artifact. Before Phase 2 can start, the following must exist: a key lifecycle procedure (generation, rotation, revocation, storage outside environment variables), the explicit migration command (PR 2.1), and tests that the strict purpose switch is off by default. Phase 2 must not enable `hybrid-v1` for production signing until those are merged and reviewed.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
