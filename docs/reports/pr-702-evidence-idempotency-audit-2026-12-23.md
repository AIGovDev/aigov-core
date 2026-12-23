# PR #702 evidence-ingest idempotency audit

## Scope

PR #702 makes filesystem and PostgreSQL evidence ingestion consistent for repeated event IDs. An identical request returns the committed record as a duplicate and never returns an execution authorization. Reusing the event ID with different request content is rejected; records written before request digests were stored are also refused rather than guessed. The request digest is metadata outside the chained record hash, preserving historical chain hashes.

The PR is stacked on the bundle-digest and verification-endpoint changes in #700 and includes current `staging` changes. It adds no new execution authorization path.

## Security properties and limits

- Duplicate detection is tenant-scoped and performed while holding the ledger lock.
- Identical retries return the original record hash and do not write another record.
- A retry never reissues or reactivates an execution authorization.
- Conflicting or legacy duplicate requests fail closed with `DUPLICATE_EVENT_ID`.
- The filesystem and PostgreSQL backends use the same outcome contract.

## Validation

Local Rust formatting and 28 targeted tests passed, including idempotency, runtime integration, approval-ledger, digest-version, and verification-endpoint tests. A GitHub run then exposed three tests that still asserted the historical duplicate-error wording; the error message now retains that compatibility phrase. The compliance workflow also requires a report for this PR; this report supplies it. The next GitHub Actions run must be green before merge.

## Evaluation gate

- [x] Filesystem idempotency tests cover identical retry, conflict, concurrency, tenant isolation, restart, and legacy records.
- [x] PostgreSQL handler uses the same duplicate outcome contract.
- [x] Related local Rust integration tests pass.
- [ ] Fresh required GitHub CI is green on the final PR head.

## Human approval gate

- [ ] Review confirms that retries cannot reissue authorization.
- [ ] Review confirms tenant isolation and historical-ledger compatibility.
- [ ] Merge only after all required CI checks pass.
