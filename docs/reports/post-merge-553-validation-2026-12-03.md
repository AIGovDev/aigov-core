# Post-merge #553 validation: audit report (2026-12-03)

Scope of this change: the follow-up to PR #553 (merged to `staging` as `c43c1cb`). It contains CI fixes for the `release-validation` workflow, a diagnostic and root-cause fix for the etcd isolation readiness probe, the G15 audit package, the T09 Docker recovery procedure, the T12/T13 infrastructure specification, the release signing procedure, a read-only overlap report for PR #537, and the enterprise readiness evaluation. PR #537 was not modified; PR #553 was not reopened.

## What changed in core paths

- `.github/workflows/release-validation.yml`: the job now runs on a pinned `ubuntu-24.04`, applies the migrations on its empty service database, installs the test dependencies (psycopg, PyNaCl, requests, cryptography, pytest-timeout, smolagents 1.26.0, uv), installs PostgreSQL 16 server binaries and etcd 3.4.30 (SHA-256 verified), builds the release and fault-injection binaries, and sets `AIGOV_POLICY_DIR` to `rust/`.
- `python/tests/test_fencing_isolation_dpv.py`: the readiness probe read `etcdctl` output on stdout only. On the runners, `etcdctl` 3.4.30 writes the `is healthy` verdicts to stderr, so the probe could not succeed there. The probe now reads both streams and requires exit code 0. The 40 s bound, the wait loop and the assertion are unchanged. On failure, the report includes the probe's own output, port owners, process state and the end of each member log.
- `python/tests/pg_readiness.py` is not changed in this PR (it was changed in #553).

## Verification

- `release-validation` on the frozen code head `6574a20`: success. Full Rust suite: passes. Full Python suite: 1718 passed, 79 skipped, 0 failed (run 47142656427).
- Earlier runs on this branch, for the record: 47109596063, 47115435870, 47118644461 failed on environment gaps fixed in the commits listed above; 47122123522, 47130078119 and 47138436110 failed only on the isolation readiness check, whose root cause is above.
- `compliance` on `6574a20` failed at the report gate: this change touches core paths and had no `docs/reports/*.md` change. This report is that change.

## Limits

- The GitHub-hosted runner is not an independently provisioned Linux VM. Passing it is not T12.
- The CLA workflow runs on `6574a20` ended with `startup_failure` without jobs; their files are identical to `staging`. The cause was not determined from the API.

## Owner decisions still open

Docker restart, paid infrastructure, Railway changes, external audit, production signing key, merge of this PR, and the T12/T13 infrastructure. See `docs/release/enterprise-readiness-2026-12-03.md`.

## Evaluation gate

Passes for the internal items in this change: the Rust suite passes and the full Python suite passes on the final code HEAD
(`release-validation`, 1718 passed, 79 skipped, 0 failed on `6574a20`, and the same suite on the final HEAD named in the checklist);
the isolation readiness probe reads both `etcdctl` output streams; the report gate (`make gate`) accepts this report.
Does not pass for the enterprise items, which remain open: T12 (no independently provisioned Linux VM), T13 (no separate hosts),
T14 (staging provenance unverified), G15 (no external audit), L09 (no production signing procedure run; no key), L06 (NO-GO).
CI on the final HEAD is the evidence for the code; it does not establish an independent audit.

## Human approval gate

Not approved for production by this report. Enterprise production stays NO-GO. The owner decides: the Docker restart and its
backups (T09), paid infrastructure for T12 and T13, the Railway position, the external audit, the production signing key, the
merge of this follow-up PR, and the order of integration with PR #537 (see the overlap report). Merging is a separate decision.
