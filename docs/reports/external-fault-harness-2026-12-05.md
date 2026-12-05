# External-host fault harness (T13 implementation, 2026-12-05)

Scope: the implementation of the external-host fault tests and their guard, transport, evidence and orchestration, plus the CI unit tests for them. No host was provisioned and no destructive action was run.

## What changed
- `scripts/infra/external/guard.py`: fail-closed validation (destructive token, at least three named private hosts, private Core URLs, a test database over TLS with a private address, a per-run key file).
- `scripts/infra/external/transport.py`: SSH transport with an allowlist (programs, firewall rules with the aigov-test marker, one aigov-test unit per service command).
- `scripts/infra/external/faults.py`: partition and quorum-loss faults recorded for exact heal and restart.
- `scripts/infra/external/evidence.py`: hash-chained evidence log.
- `scripts/infra/external/run_external_validation.py`: orchestration with machine identity capture and manifest.
- `python/tests/test_external_host_faults.py`: scenarios for partition, quorum loss, replay and preservation. Stale-primary, fencing, failover and rejoin fail on purpose.
- `tests/test_external_harness.py`: 15 unit tests of the guard, allowlist, heal and evidence chain. Run in `aigov-core-portable`.

## Evaluation gate
- Verified locally: the 15 harness unit tests pass; the orchestrator refuses to run without the destructive token; the scenario module parses and skips without the token.
- Not verified: any scenario against separate hosts. No host exists. T13 is not complete.
- The four implemented scenarios assert the stated behaviour; if the live run shows that the Core does not consult etcd on the authorization path, the quorum-loss assertion will fail and the result will be reported as a finding, not weakened.
- Stale-primary, fencing, failover and rejoin are not implemented and cannot pass.

## Human approval gate
Not approved for any run against provisioned hosts. Provisioning needs the owner's approval, with the cost and risk stated in `docs/operations/owner-approval-request-2026-12-05.md`. Nothing here merges, tags, publishes or deploys.
