# Hybrid canonicality, integer range and signature regression tests (2026-12-16)

## Scope

Follow-up to the post-merge audit of PR #584. The base is `origin/staging` at `ac1f9b22`. The change covers three cryptographic items and nothing else. It does not touch the container image, which is a separate PR.

1. **Timestamp canonicality (Python).** The hybrid Python verifier accepted Unicode decimal digits in timestamps, because `\d` matches them. Rust refuses those. The verifier now accepts only ASCII digits. Leap seconds (`:60`) are now refused by the Rust hybrid check as well, because chrono accepted them and Python cannot represent them.
2. **Integer range (both languages, legacy and hybrid export paths).** Both paths share `document_digest_sha256`. Python refused floats only. Rust refused floats and every integer it could not store as `i64` or `u64`. Python now enforces the same explicit range, `[-2^63, 2^64-1]`. Out-of-range integers are refused, never converted to floats.
3. **Cryptographic regression tests.** One flipped bit in an otherwise valid Ed25519 signature, and separately one in a valid ML-DSA-65 signature, must be refused by the cryptographic verification step. Both languages assert the slot-specific message. The Python verifier previously reported a single generic message. It now reports the same two messages as Rust.

## Changes

- `python/aigov_py/hybrid_export.py`: ASCII-only timestamp regex; separate Ed25519 and ML-DSA-65 verification messages.
- `rust/src/hybrid_export_signing.rs`: leap seconds refused in `require_canonical_timestamp`.
- `python/aigov_py/audit_export_signing.py` and `rust/src/audit_export_signing.rs`: explicit integer range in the shared export digest; the refusal message now names both rules.
- Shared vectors: `contracts/fixtures/interop/export-integer-range-vectors.json` (raw JSON text, so each parser sees the literal number) and `contracts/fixtures/interop/hybrid-timestamp-vectors.json`.
- New tests: `rust/tests/export_integer_range.rs`, `rust/tests/hybrid_timestamp_vectors.rs`, `rust/tests/hybrid_signature_bitflip.rs`; `python/tests/test_export_integer_range.py`, `python/tests/test_hybrid_timestamp_vectors.py`, `python/tests/test_hybrid_signature_bitflip.py`.
- CI: the new Python integer test is in the smoke job; the hybrid tests and lint targets are in `hybrid-crypto.yml`.
- Documentation: `docs/security/hybrid-audit-export.md` gains a section on canonical encoding and accepted values.

## Evaluation gate

Status: pass for the local checks listed below. The GitHub checks on the PR head are the authority for merge.

Executed locally, exact commands and results:

- `cargo test --locked --release --test export_integer_range --test hybrid_timestamp_vectors --test hybrid_signature_bitflip --test hybrid_export --test export_signature_binding` in `rust/`: 17 passed, 0 failed.
- `cargo clippy --locked --lib -- -D warnings` in `rust/`: pass.
- `cargo fmt --manifest-path rust/Cargo.toml --all -- --check`: pass.
- Python, through a direct runner, because pytest's disk guard could not start on the host. The test bodies ran with the Rust `hybrid_export_once` binary built from this branch: 62 passed, 0 failed, 0 skipped, covering the new integer, timestamp and bit-flip tests, the existing hybrid tests (including both interoperability directions), the legacy export binding and v3 shared-vector tests, the audit-export signing tests, the crypto-claim tests and the Rust-signed interop test.
- Python `test_signed_audit_export_bundle_demo.py` (3 tests) ran and passed on an earlier build of this branch, before final formatting. It was not re-run after formatting.
- Ruff `check` and `format --check` with `--target-version py311` for the five Python files CI lints: pass.
- `make gate`, `make core-runtime-examples-check`, `make reference-integrations-check`, `make reconstructible-demo-check`, `scripts/validate_docs_links.py`: pass.

Not executed on the host, and left to CI:

- The full Python suite and the full Rust `cargo test --locked` suite. The host has 1.4 GB free, which is not enough for either.
- Ruff on `python/aigov_py/audit_export_signing.py`. CI does not lint that file, and it already contained import-order findings before this change, so it was not reformatted.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
