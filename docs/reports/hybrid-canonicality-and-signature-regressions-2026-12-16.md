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

Status: pass for every local check listed below, on the branch head after merging `origin/staging` at `1bfd1b77` (PR #590 included). The GitHub checks on the PR head are the authority for merge.

Executed locally, exact commands and results:

- `cargo fmt --manifest-path rust/Cargo.toml --all -- --check`: pass.
- `cargo test --locked` in `rust/` (the full suite, debug profile, as `aigov-core-portable` runs it): 581 passed, 0 failed, 47 ignored. The ignored tests need `AIGOV_TEST_PG_ADMIN_URL` and are ignored in CI's portable job too.
- `cargo clippy --locked --lib -- -D warnings` in `rust/`: pass.
- Hybrid-crypto pytest, as `hybrid-crypto.yml` runs it, with `AIGOV_HYBRID_RUST_BIN` set to the release `hybrid_export_once` built from this branch: `python -m pytest python/tests/test_hybrid_export.py python/tests/test_hybrid_signature_bitflip.py python/tests/test_hybrid_timestamp_vectors.py python/tests/test_export_integer_range.py -q -rs`: 33 passed, 0 failed, 0 skipped. This includes both interoperability directions.
- Python smoke pytest, as `python-aigov.yml` runs it (the list in its "Python smoke tests" step, from `python/`): 139 passed, 0 failed.
- Ruff `check` and `format --check` with `--target-version py311` on the hybrid, test and docs-validator files (the hybrid workflow list) and on the smoke-job file list: pass.
- `uv lock --check` with uv 0.13.15 and a frozen `uv sync` with the `dev`, `pqc`, `runs-postgres` and `agent-reference` extras: pass.
- `make gate`, `make core-runtime-examples-check`, `make reference-integrations-check`, `make reconstructible-demo-check`, `scripts/validate_docs_links.py`: pass.

Not executed locally: the PostgreSQL-gated Rust tests (`AIGOV_TEST_PG_ADMIN_URL` is not set) and the full Python suite. The full Python suite runs nightly (release validation). `audit_export_signing.py` is not in CI's lint list and was not reformatted.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
