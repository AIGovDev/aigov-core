# Phase 4, step 3: Python parity and bidirectional shared vectors for authorizations (2026-12-23)

## Scope

Phase 4 step 3. The authorization, approval and revocation artifacts of step 1 now have a Python reference that mirrors the Rust verifier,
with shared vectors checked in both directions.

- `python/aigov_py/authorization_hybrid.py`: builders, approval, authorization and revocation verification, in the same order and with the
  same refusal reasons as `rust/src/authorization_hybrid.rs`.
- `scripts/phase4/generate_phase4_vectors.py`: 24 Python-generated cases. Expectations are written by hand and checked against the reference before
  the file is written.
- `rust/src/bin/phase4_emit_vectors.rs`: 11 Rust-generated cases with Rust signatures. Expectations are written before verification.
- `contracts/phase4/vectors.json` and `contracts/phase4/rust_vectors.json`.
- `python/tests/test_phase4_vectors.py` (Python reads both files) and `rust/tests/phase4_vectors.rs` (Rust reads both files): 36 and 2 tests.
- `.github/workflows/hybrid-crypto.yml`: the new files are added to the lint, format and test lists.

## Cases

Acceptance; expiry; not-yet-valid; tool, argument and audience substitution; cross-tenant presentation; revoked and replayed authorizations;
an authorization naming another approval; outliving the approval; an approval for other arguments; an expired approval; purpose confusion (an
approval presented as an authorization); a stripped signature; a downgraded profile; a tampered payload; an authorization signed by another tenant's
key; key revocation judged now and at key time; the approval alone; an effective revocation; a not-yet-effective revocation; a revocation for another
tenant.

## Findings

- The Python reference's first run disagreed with the generator on the success return value. The generator and the reference now agree that
  acceptance is `ok`; the reference returns the authorization id from the Rust side and the generator's runner was corrected, not the expectation.
- A revocation's tenant check runs after the signature and the tenant scope of the signing key, so a mis-scoped revocation is refused as
  `tenant_not_covered` before the tenant comparison (both implementations).

## What this does not cover

- The HTTP ingest path and the PostgreSQL path are not in the vectors (covered by their own Rust suites, `authorization_pg`).
- Mutation sweeps (as in Phase 3's adversarial suite) are not yet run over Phase 4 artifacts.
- The revocation window and the HTTP wiring remain open (see `phase4-commit-enforcement-2026-12-23.md`).

## Test results

- Python `test_phase4_vectors.py`: 36 passed (24 Python-generated and 11 Rust-generated cases, plus the coverage check).
- Rust `phase4_vectors`: 2 passed (both files).
- `cargo test --locked` (full): 833 passed, 0 failed, 68 ignored.
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass. `make gate`: pass.
- Locked `ruff check` and `ruff format --check` on the workflow's Python file list, from the repository root under bash: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
