# Historical policy verification command (2026-12-22)

## Scope

Phase 2: historical evidence verification. `policy_historical_verify_once` answers two separate questions and prints a
machine-readable report on stdout:

- **Historical acceptance.** Was this exact bundle valid when the database first accepted its revision? The time used is the
  database-recorded acceptance time, never the signer's claimed creation time. Key validity and signature expiry are both
  judged at that time.
- **Current authorization.** Does the bundle verify at the verifier's clock (or at `--now`, for audit replay)? A key revoked
  since acceptance leaves the historical answer unchanged and refuses current use.

Exit status: 0 historically valid, 1 refused, 2 unavailable (no recorded acceptance, or inconsistent history), 3 input error.
Scripts must treat anything but 0 as not verified.

The report carries the bundle digest, the revision, the recorded status (`recorded`, `missing`, `digest_mismatch`,
`inconsistent`), the acceptance time, both verdicts with their reasons, and the SHA-256 of the trust registry snapshot.

## Fail-closed behaviour

- No recorded acceptance for the revision: `unavailable`, never valid.
- A recorded digest that differs from the document: `refused`.
- More than one recorded acceptance: `unavailable` (inconsistent).
- A tampered document, an unknown key, a revoked key at the acceptance time, or a key outside its tenant binding: `refused`.

## Tests

- `rust/tests/policy_historical.rs` (11): accepted before a later revocation is historically valid but not currently
  authorized; accepted after the revocation is refused whatever the signer claimed; no recorded acceptance is unavailable;
  a different recorded digest is refused; inconsistent history is unavailable; an unrevoked bundle is valid and authorized;
  a tampered document is not valid.
- `rust/tests/policy_historical_cli_pg.rs` (ignored by default, PostgreSQL): the command reads a real recorded acceptance and
  reports valid; the same bundle is not authorized in 2030 after a 2029 revocation; an unrecorded revision exits 2.

## Evidence

- `cargo test --locked`: 647 passed, 0 failed, 50 ignored (PostgreSQL-gated).
- The PostgreSQL-gated command test was run against a local PostgreSQL 16.14 server (throwaway databases) and passed.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the merge-group commit is the authority for merge.

- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.

## Limitations

- Historical verification needs the registry snapshot that applied at the time. The command does not reconstruct a
  snapshot from the database; registry history is not stored. The report's SHA-256 lets an archived snapshot be matched.
- The acceptance time is the database clock. It is not an external timestamp; an independent checkpoint is a Phase 3 item.
- A revision accepted before the history table existed has no row, so it is unavailable.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
