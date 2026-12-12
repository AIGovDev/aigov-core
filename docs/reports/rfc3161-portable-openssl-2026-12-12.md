# RFC 3161 test certificates: portable OpenSSL issuance (2026-12-12)

## Scope

`rust/tests/rfc3161_vectors_and_tsa.rs` issued the test TSA certificate with `openssl x509 -not_before/-not_after`. Those options
exist only in OpenSSL 3.4 and later. The `release-validation` workflow runs on `ubuntu-24.04`, which ships OpenSSL 3.0, so the
two validity-window tests failed there with `x509: Use -help`. The helper now uses `openssl ca -startdate/-enddate` with a minimal
CA configuration written by the test. The assertions and the test set are unchanged.

## Evaluation gate

- Local: `cargo test --locked --test rfc3161_vectors_and_tsa` in `rust/`: 8 passed, 0 failed. The local OpenSSL is 4.1, so this
  run does not by itself show that OpenSSL 3.0 accepts the new invocation.
- Runner check: `release-validation` dispatched on branch `fix/rfc3161-portable-openssl` (run 49019685951). The result is
  recorded in the pull request, not here, until that run completes.
- The change affects only test code. No production code, API, ledger format or policy changes.
- Second failure on the same run: the Python TSA tests (`python/tests/test_rfc3161_timestamps.py`,
  `python/tests/test_tsa_policy_and_revocation.py`) failed in `openssl ts -reply` on the runner. Their `tsa.cnf` lacked
  `signer_digest = sha256` and `crypto_device = builtin`, which the Rust test configuration (passing on the runner) has. Both lines
  are added. Local: `pytest tests/test_rfc3161_timestamps.py tests/test_tsa_policy_and_revocation.py` (OpenSSL 4.1): 28 passed. The
  runner result is the release-validation dispatch run recorded in the pull request.
- Third failure on the second run: `python/tests/test_rfc3161_timestamps.py` had its own `openssl x509 -not_before` helper
  (`_openssl_x509_window`). It now issues through `openssl ca -startdate/-enddate` with a generated CA configuration, as the Rust helper does.

## Human approval gate

- Not approved. Pending review by a maintainer. The pull request targets `staging` and is not merged.
- PR #579 (`staging` to `main`) depends on this change only for the `release-validation` check, which is not a required check on
  `main`. Its required checks are unchanged by this report.
