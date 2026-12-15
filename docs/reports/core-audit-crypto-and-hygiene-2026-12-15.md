# Core audit: post-quantum status, signature interop, repository hygiene (2026-12-15)

Scope: `origin/staging` at `f9a6748d`. `main` was `296fc395` (PR #579 merged; `main` tree equals `staging`). The audit was run from a clean worktree; no runtime code was changed by this report or by the PR that adds it.

## 1. Post-quantum cryptography

**Answer: not implemented.** The only signature algorithm accepted by either language is `Ed25519`.

| Question | Result | Source |
|---|---|---|
| Accepted algorithms | exactly `{Ed25519}` in Python and Rust | `python/aigov_py/policy_bundle_signing.py` (`ALLOWED_SIGNATURE_ALGS`), `rust/src/policy_signing.rs` (`ALLOWED_SIGNATURE_ALGS`) |
| Export path uses the same set | yes (same object in Python, same constant in Rust) | `python/aigov_py/audit_export_signing.py`, `rust/src/audit_export_signing.rs` |
| ML-DSA, SLH-DSA, ML-KEM, hybrid code or dependencies | none in Rust (`Cargo.lock` has no PQC crate) or Python (`pyproject.toml`: PyNaCl, sigstore, no PQC package) | manifests |
| Documented status | "No post-quantum algorithm is in production code"; "Design only. Nothing implemented." | `docs/security/crypto-agility-and-pqc-plan.md`, `docs/security/pqc-checklist-status-2026-12-05.md` |
| Release-build enablement or documented commands | nothing to enable; no feature flag or command exists | repository search |
| FIPS 203/204/205 relevance | none: no FIPS algorithm is used | — |

RFC 3161 timestamping (`python/aigov_py/rfc3161.py` on `staging`; Rust `rfc3161_vectors_and_tsa.rs`) and hash-linked ledger evidence are classical mechanisms and are not post-quantum. They are not described as post-quantum in the code or the docs.

Downgrade and malformed-input behaviour, verified by the tests in section 4:
- Unsupported algorithm (`ML-DSA-65`) is refused with `unsupported signature alg`, not ignored.
- Key is selected by `kid`; an unknown or wrong key is refused.
- Forged bytes are refused; tampering with any signed field (including `policy_version`, `environment`, `signer`, `expires_at_utc`) is refused by the digest check.

## 2. Cross-language signature interop

A record signed by the Rust signer (`rust/src/bin/sign_audit_export_once.rs`, v3 Ed25519) is committed under `contracts/fixtures/interop/` with its public key only. `python/tests/test_rust_signed_interop.py` verifies it in Python. The reverse direction (Python signs, Rust verifies) is covered by `python/tests/test_signed_audit_export_bundle_demo.py`, which runs the Rust verifier.

Shared digest vectors (`contracts/fixtures/signature-v3-digest-vectors.json`, `audit-export-v3-digest-vectors.json`) are reproduced by both languages.

## 3. Repository hygiene

- Removed `python/build/` (146 tracked generated files). Four files differed from `python/aigov_py/` and `rfc3161.py` was missing. Nothing referenced it.
- Broken path references: 207 across Markdown files. Examples: `scripts/validate_docs_links.py` (does not exist), `rust/src/stripe_webhook.rs` and `rust/src/tenant_registry.rs` (do not exist in this repository).
- `make gate` checks only that `docs/reports` exists, so the documentation gate does not validate links.
- `cargo fmt --check` fails crate-wide (675 hunks); CI formats one file only.
- Python dependencies are lower bounds with no lockfile.
- Documented hosted endpoints (`/v1/sign`, Stripe webhook, `/billing/*`, `/user/installations`, `/pricing`) are not implemented in this repository.
- Gitleaks: 3 findings, all shell-variable references in `docs/hosted-backend-deployment.md` (false positives). No private keys or tokens in tracked files.
- `unsafe` in `rust/src`: four occurrences, two of them `libc::flock` FFI calls, the others comments or test assertions.

## 4. Test evidence

| Suite | Result | Notes |
|---|---|---|
| `cargo test --locked` (rust/) | 572 passed, 0 failed, 47 ignored | matches nightly CI run exactly |
| Rust PostgreSQL-gated tests (46) | 46 passed | throwaway PG 16 cluster with a synchronous standby; the two-volume test ran via `make two-volume-rollback` |
| `cargo clippy --locked --lib -- -D warnings` | pass | |
| Targeted Python: signing, keys, RFC 3161, CLA, evidence, PG integration, PG durability, registry PG | 171 passed, 0 skipped | |
| New in this PR: `test_rust_signed_interop.py`, `test_crypto_claims.py`, `test_repo_hygiene.py` | 13 passed | |
| New in this PR: `rust/tests/crypto_claims.rs` | 2 passed | |
| Full Python suite (nightly CI, `f9a6748d`) | 1802 passed, 86 skipped | skip reasons not logged (run used `-q`) |
| `cargo audit` | 0 vulnerabilities; 2 warnings (`chrono` unmaintained, `pin-project-lite` yanked) | |
| `pip-audit` (installed environment) | no known vulnerabilities | |

Not run locally: the full Python suite. Its disk guard requires 8 GB free, and the audit host was at 99% capacity.

Two environment caveats: the Rust PG run used a `SQL_ASCII` cluster, and the Python PG run used UTF-8. A `SQL_ASCII` server makes psycopg return `bytes`, which first appeared as a test failure and was caused by my cluster setup, not by the product.

## 5. CI on the PR that adds this report

`report_gate` failed for the PR before this file existed, because changes under `python/` and `rust/` count as core changes and require a report in `docs/reports/`. This report is that report. Downstream jobs (`report_content`, `make_verify`, `evidence_pack`, `upload_evidence_packs`, `compliance-gate`) fail closed on `report_gate` and were not independently evaluated.

## 6. Remaining blockers before release readiness

1. Resolve the 207 broken doc references, or add a real link validator to `make gate`.
2. Decide on a Python lockfile and reproducible dependency pins.
3. Decide whether to format the whole crate or keep one-file enforcement.
4. Reconcile the documented hosted endpoints with what this repository implements.
5. Owner decision on binding `CLA / agreement` to the first-party app (see `docs/ci/proposed-admin-changes.md` §2).

## Evaluation gate

Status: pass for the local evidence in section 4. The PR's CI is evaluated separately and must be green on its head before merge.

Evidence:
- Rust, PostgreSQL, and targeted Python suites were run locally on `f9a6748d` (section 4).
- The three new Python tests and the new Rust test pass locally.
- Required CI checks on the PR head are the authority for merge; this report does not replace them.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
