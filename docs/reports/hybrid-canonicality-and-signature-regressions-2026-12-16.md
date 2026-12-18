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

Status: pass for every local check below, run on the branch after merging `origin/staging` at `4915d119` (46 staging commits, including PR #590 and later changes). The GitHub checks on the PR head are the authority for merge.

Staging divergence checked before the merge: the 46 commits touch no file that this branch changes, no dependency manifest or lockfile (`python/pyproject.toml`, `python/uv.lock`, `rust/Cargo.toml`, `rust/Cargo.lock`), no `contracts/` fixture, and no canonicalization, signing or verification code. Its Python and Rust changes are an OpenTelemetry runtime adapter and a runtime integration test. The merge had no conflicts. The cryptographic files and tests are byte-identical to the previously reviewed head.

Executed locally on the merged tree, exact commands and results:

- `cargo fmt --manifest-path rust/Cargo.toml --all -- --check`: pass.
- `cargo test --locked` in `rust/` (full suite, debug profile, as `aigov-core-portable` runs it): 581 passed, 0 failed, 47 ignored. The ignored tests need `AIGOV_TEST_PG_ADMIN_URL`.
- `cargo clippy --locked --lib -- -D warnings`: pass.
- Hybrid-crypto pytest, as `hybrid-crypto.yml` declares it: `python -m pytest python/tests/test_hybrid_export.py python/tests/test_hybrid_signature_bitflip.py python/tests/test_hybrid_timestamp_vectors.py python/tests/test_export_integer_range.py -q -rs` with `AIGOV_HYBRID_RUST_BIN` set to the debug `hybrid_export_once` built from this tree: 33 passed. This includes both interoperability directions.
- Python smoke pytest, as `python-aigov.yml` declares it: 139 passed. The branding-namespace test: pass.
- Ruff `check` and `format --check` for the hybrid and smoke file lists: pass.
- `uv lock --check` (uv 0.13.15) and a frozen `uv sync` with the `dev`, `pqc`, `runs-postgres` and `agent-reference` extras: pass.
- Full Python suite, `python -m pytest tests -q`, with the release `aigov_audit` built from this tree: 1695 passed, 0 failed, 242 skipped. The skip count differs from the nightly run (86 skipped on an earlier head), which is consistent with this host lacking some services that the nightly job provisions. A first full run failed 35 tests because the release `aigov_audit` binary was missing from the worktree. Those tests passed after the binary was built.
- Trivy `fs` with the CI configuration (`--scanners vuln,license --ignore-unfixed --severity CRITICAL,HIGH --exit-code 1`) over the whole tree: clean, exit 0.
- `make gate`, `make core-runtime-examples-check`, `make reference-integrations-check`, `make reconstructible-demo-check`, `make governance-standards-check`, `make runtime-packaging-check`, `make runtime-observability-check`, `make lineage-governance-check`, `scripts/validate_docs_links.py`: pass.
- CLA unit tests (`tests/test_cla_*.py`): 79 passed. CLA workflow security guard: pass. External fault-harness unit tests: pass.
- `docker buildx build --check -f Dockerfile .`: pass.

Not executed locally: the PostgreSQL-gated Rust tests, which need `AIGOV_TEST_PG_ADMIN_URL`. CI's `aigov-core-portable` job runs the same command.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
