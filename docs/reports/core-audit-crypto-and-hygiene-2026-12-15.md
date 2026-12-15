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

## Python minimum: 3.11

`python/pyproject.toml` now declares `requires-python = ">=3.11"`, and the Python 3.10 classifier is removed. The reason is the dependency scan. On the Python 3.10 resolution branch, `pillow` 12.3.0 (5 CRITICAL, 24 HIGH), `dnspython` 2.8.0 (2 HIGH) and `filelock` 4.1.0 (1 HIGH) were reported. Every fixed release of those packages requires Python 3.11 or newer, so no 3.10 fix exists.

Compatibility impact, checked against the repository:
- **Packaging:** `pip` and `uv` refuse to install `aigov-py` on Python 3.10 with a `requires-python` message (checked with a Python 3.10 environment).
- **Locking:** `python/uv.lock` was regenerated with the CI-pinned uv 0.13.15. It has no Python 3.10 resolution branches. `uv lock --check` passes.
- **CI:** no job tested Python 3.10. Jobs use 3.11 and 3.12, so none changes. The hybrid workflow's Ruff target moved to py311.
- **Docker and SDKs:** the root `Dockerfile` builds the Rust runtime without a Python base. No other packaging manifest in the repository declares 3.10.
- **Documentation:** user-facing "Python 3.10+" statements (20 files, including quickstarts, example READMEs and the Cursor plugin guide) now say 3.11+. Historical reports are unchanged. The production-readiness row G08 says that the earlier 3.10 entry was not re-verified.
- **Contracts:** no contractual or SLA document in this repository names Python 3.10. The earlier 3.10 verification claim in G08 was not reproduced on this head.

Users who must stay on Python 3.10 cannot install this release. They should use Python 3.11 or newer. There is no supported Python 3.10 release line in this repository after this change.

## Boundaries

Hybrid signing covers detached audit exports. Policy signatures, TLS, key exchange and historic timestamp assurance remain outside this change. Local seed files are intended for offline operation. Production key custody, independent cryptographic review and deployment configuration require separate verification.

Historical reports can refer to removed workflows, other repositories or artifacts that were unavailable in this checkout. The Markdown gate checks clickable repository-local links and symlinks, not every path mentioned in prose or historical reports.

## Evaluation gate

Status: pass for the required GitHub checks on the head recorded below. Locally executed results are listed separately from CI results. Nothing in this section is reported from a test that was not executed.

### GitHub CI on the code head `9fc87574800d83182267397cf4a5ae6c89ba2ed3`

This report commit only changes documentation and is added after that code head. The final PR head, which contains this report, is the head reported in the PR description and is checked separately.

- 50 check runs: 49 success, 1 skipped (`live-staging`, scoped out for this change).
- Required contexts: `aigov-core-portable`, `CLA / agreement`, `python-smoke`, `oss-developer-experience-checks`, `enforce-branch-policy`, `compliance-gate`, `integration-gate`, `security-gate`. All success.
- `dependency-scan` (Trivy, CI configuration) success, `interop` (hybrid Rust/Python) success, `cargo-audit` success, `pip-audit` success, `secret-scan` success.
- `CLA / agreement` is a genuine engine status, not a manual post.

### Executed locally (this session, on `9fc87574` or the lock state it contains)

- `uv lock --check` with uv 0.13.15 (CI-pinned): pass.
- Frozen sync of `python/` on Python 3.11 with the `dev`, `pqc`, `runs-postgres` and `agent-reference` extras: pass.
- Install of `aigov-py` on Python 3.10 refused with a `requires-python` message: as expected.
- Trivy `fs` over the whole repository with the CI configuration (`vuln,license`, `ignore-unfixed`, `CRITICAL,HIGH`): 0 findings. Before this change the same scanner reported 32 findings in `python/uv.lock`.
- `cargo fmt --check` across the Rust crate: pass.
- `make gate`, `make core-runtime-examples-check`, `make reference-integrations-check`, `make reconstructible-demo-check`, `make governance-standards-check`, `make runtime-packaging-check`, `make runtime-observability-check`, `make lineage-governance-check`: pass.
- CLA unit tests (`tests/test_cla_*.py`): 79 passed. CLA workflow security guard: pass. External fault-harness unit tests: pass.
- Python smoke job, lint steps: `ruff check` and `ruff format --check` for the hybrid files and the smoke files: pass after the lint-only fixes. Replay viewer hash-chain Node test: pass.
- Hybrid Python tests (`python/tests/test_hybrid_export.py`) against the hybrid Rust binary built from this branch: 3 passed, covering both interop directions and the negative cases.
- Python smoke test files (17 files, from the CI list), run with a direct runner because pytest's disk guard could not start on this host: 84 passed, 0 failed, 15 not run. The 15 require `parametrize` or fixtures that only pytest provides. They are not reported as passing.

### Author-reported, not reproduced on this host

- `cargo test --locked` in `rust/`: 575 passed, 47 ignored. The Rust sources are unchanged since the earlier verified run on `431b8a7c`. GitHub `aigov-core-portable` (which runs this command) is success on `9fc87574`.
- `cargo clippy --locked --lib -- -D warnings`: reported passing earlier; not re-run here (disk).
- Full Python suite: 1,607 passed, 299 skipped. Not reproduced: the disk guard blocked a full pytest session on this host, and PostgreSQL, etcd, fault-injection and multi-host environments were not provisioned.

No production deployment or independent cryptographic audit was performed.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
