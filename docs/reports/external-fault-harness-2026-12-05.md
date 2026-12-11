# External-host fault harness (T13 implementation, 2026-12-05)

Scope: the implementation of the external-host fault tests and their guard, transport, evidence and orchestration, plus the CI unit tests for them. No host was provisioned and no destructive action was run.

## What changed
- `scripts/infra/external/guard.py`: fail-closed validation (destructive token, at least three named private hosts, private Core URLs, a test database over TLS with a private address, a per-run key file).
- `scripts/infra/external/transport.py`: SSH transport with an allowlist (programs, firewall rules with the aigov-test marker, one aigov-test unit per service command).
- `scripts/infra/external/faults.py`: partition and quorum-loss faults recorded for exact heal and restart.
- `scripts/infra/external/evidence.py`: hash-chained evidence log.
- `scripts/infra/external/run_external_validation.py`: orchestration with machine identity capture and manifest.
- `scripts/infra/external/remote.py` and `remote_pg.py`: remote Core and PostgreSQL adapters (narrow allowlist).
- `python/tests/test_external_host_faults.py`: seven scenarios: partition with recovery, preservation of acknowledged rows, replay on another host, fencing (negative control and confirmation), automated failover with eligible-candidate selection, stale-primary refusal, and former-primary rejoin. The module is destructive and skips unless `AIGOV_TEST_EXTERNAL_DESTRUCTIVE` is set.
- `tests/test_external_*.py`: 40 contract tests (`test_external_harness.py` 15, `test_external_remote.py` 13, `test_external_remote_pg.py` 12) covering the guard, allowlist, heal, evidence chain and remote adapters. CI runs them in `aigov-ci` as "External fault harness unit tests".

## Evaluation gate
- Verified locally (2026-12-06, on `13c8a34`): `python3 -m unittest discover -s tests -p 'test_external_*.py'` ran 40 tests, all OK. The orchestrator refuses to run without the destructive token. The scenario module parses (AST check); it was not executed, because it needs `pytest` and the destructive token.
- CI on `13c8a34`: 14 workflow runs, all successful (checked with `gh run list`). In `aigov-ci` run 47620080786, the step "External fault harness unit tests" succeeded.
- Not verified: any scenario against separate hosts. No host exists, and no managed PostgreSQL is configured. T13 is not complete.
- The scenarios assert the stated behaviour. If a live run shows that the Core does not consult etcd on the authorization path, the quorum-loss assertion will fail and the result will be reported as a finding, not weakened.

## Human approval gate
Not approved for any run against provisioned hosts. Provisioning needs the owner's approval: two Core hosts, one managed PostgreSQL 16 (private, TLS), and the `AIGOV_TEST_EXTERNAL_*` variables, as listed in `docs/release/final-acceptance-matrix-2026-12-05.md` (T13) and `docs/operations/external-fault-tests.md`. Nothing here merges, tags, publishes or deploys.
