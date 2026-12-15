# Core audit: hybrid signatures and repository hygiene

## Scope

The baseline audit on `staging` `f9a6748d` found Ed25519-only legacy signatures, tracked generated Python output, stale documentation paths, incomplete formatting enforcement and no Python lockfile. This change builds on the audit branch of PR #584.

## Changes

- Added an opt-in detached audit-export signature format requiring both Ed25519 and ML-DSA-65. Rust and Python can each sign and verify the other implementation's output. Trust is supplied independently, with issuer, key pair, activation window and revocation checks.
- Kept legacy v3 policy and export allowlists unchanged. Hybrid verification does not fall back to legacy verification.
- Removed broken Markdown link destinations and the dangling demo report symlink. Added a repository-local Markdown link and symlink check to `make gate`. The check excludes fenced examples, external URLs and fragment validation.
- Applied `cargo fmt` across the Rust crate and enabled the full formatting check in CI.
- Added a universal Python lockfile and frozen installs to the portable and hybrid CI jobs.
- Clarified which hosted billing and preview routes are absent from the Core router and corrected the description of the team API.

## Boundaries

Hybrid signing covers detached audit exports. Policy signatures, TLS, key exchange and historic timestamp assurance remain outside this change. Local seed files are intended for offline operation. Production key custody, independent cryptographic review and deployment configuration require separate verification.

Historical reports can refer to removed workflows, other repositories or artifacts that were unavailable in this checkout. The Markdown gate checks clickable repository-local links and symlinks, not every path mentioned in prose or historical reports.

## Evaluation gate

Status: pass for the checks listed under "Re-run on the PR head". The remaining results are author-reported and were not reproduced on the final head; GitHub CI is the authority for them.

Re-run on the PR head (exit status 0):
- `make gate`, `make core-runtime-examples-check`, `scripts/validate_docs_links.py`.
- `uv lock --check` with uv 0.13.15 (the version CI pins).
- `cargo fmt --check` across the Rust crate.
- Ruff check and format for the new hybrid and docs-validator Python files.
- Hybrid Rust test (`cargo test --test hybrid_export`, release profile) and the three hybrid Python test bodies. Interop passed in both directions: a Rust-signed envelope verified in Python, and a Python-signed envelope verified by the Rust CLI. Negative cases cover altered metadata and document content, missing or invalid signatures (each slot separately), revoked keys, activity windows, expired signatures and a forged ML-DSA slot.
- Claim-lock and Rust-signed-record tests.

Author-reported, not reproduced on the final head:
- `cargo test --locked` in `rust/`: 575 passed, 47 ignored.
- `cargo clippy --locked --lib -- -D warnings`.
- Full Python suite (locked dev, pqc, runs-postgres and agent-reference extras): 1,607 passed, 299 skipped, 66 warnings. External PostgreSQL, etcd, fault-injection and multi-host environments were not provisioned for the reproduction.
- Python smoke suite: 130 passed.

No production deployment or independent cryptographic audit was performed.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
