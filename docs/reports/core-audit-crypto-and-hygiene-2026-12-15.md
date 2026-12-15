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

Status: local checks passed.

- `cargo test --locked` in `rust/` passed 575 tests, with 47 ignored.
- `cargo clippy --locked --lib -- -D warnings` and crate-wide `cargo fmt --check` passed.
- Full Python suite with the locked dev, pqc, runs-postgres and agent-reference extras passed 1,607 tests, with 299 skipped and 66 warnings. External PostgreSQL, etcd, fault-injection builds and multi-host environments were not provisioned.
- Rust/Python hybrid interop passed in both directions. Negative tests cover altered metadata, missing or invalid signatures, revoked keys and expiry.
- `make gate`, `uv lock --check`, and Ruff checks for the new Python files passed.

GitHub CI on the final PR head must be checked separately. No production deployment or independent cryptographic audit was performed.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
