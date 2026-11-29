
## Remediation pass (2026-11-29, second pass): status per item

Code head for the results below: the commit before this section was added (see the commit log). Results were read from local runs and
the GitHub Actions runs for that head.

| Item | Status | What is in place, and the evidence |
|---|---|---|
| P0 durability | **DONE locally, with a documented trade-off** | Every database append verifies on the primary, inside its transaction: not a standby; `synchronous_commit` waits for a standby; with the default `AIGOV_DB_DURABILITY=sync`, a synchronous standby is streaming. Otherwise the append is refused with `DURABILITY_UNVERIFIED` and nothing is recorded. No fallback to asynchronous commits. `single_node` is an explicit opt-in and is not zero-loss HA. Tests: `test_pg_durability_dpv.py` (7 passed). The former async-loss violation is now a passing regression test (`test_pg_failover_dpv.py`). Trade-off stated in `docs/architecture/multi-host-core.md` section 7. |
| P0 fencing and split brain | **NOT DONE. CRITICAL, OPEN.** | No fencing exists. The stale-primary test is a strict expected failure and stays open. The architecture option that claimed a PostgreSQL advisory-lease fence is withdrawn (architecture doc, section 7). A real fence needs an authority outside the database cluster, fencing tokens checked at the store, and infrastructure fencing of the old primary. Selecting and building that is the next step. |
| P0 tenant-scoped event IDs | **DONE** | Root cause: migration 0007 added a global unique index on `ledger_events(event_id)`. Migration 0009 drops it. The duplicate lookup is tenant-scoped. Tests: `test_event_id_cross_tenant_dpv.py` (4 passed: concurrent identical IDs across tenants both accepted; same-tenant duplicate refused when different and idempotent when identical; no disclosure to another tenant; global index absent). Existing rows stay valid. |
| P0 activation crash consistency | **DONE for the four persistence boundaries** | Test-only crash points at: before the anchor write; inside the transaction; after the filesystem write and before commit; after commit and before the response. Test: `test_policy_activation_crash_dpv.py` (4 passed, under concurrent revision-1 issuance). Each case checks the anchor, old-bundle restart refusal when the filesystem is ahead, recovery on the new bundle, no late revision-1 authorization, consumption uniqueness, and chain verification. The "during cache reconciliation" case is covered by the filesystem-write boundary, since the watermark is the only filesystem state. Release binaries contain no crash-point names (`scripts/check_no_fault_injection.py`: ok). The fault build may start as staging only when the test names it (`AIGOV_TEST_FAULT_ALLOW_ENV=staging`); prod is still refused. This is a decision to review. |
| P0 failover and rejoin | **NOT DONE** | No failover procedure, promotion, reconnection, or stale-primary rejoin tooling exists. The existing tests cover synchronous failover under load and partitions only. |
| P0 CI coverage and the blocked Python tests | **PARTIAL** | Branding check added to `python-aigov.yml`. The Python suite passes alone with a unique owner ID: 1405 passed, 0 failed, 2 errors. The two errors are the Docker-blocked container tests. The multi-host workflow (remote commits on this branch) runs the new failover, durability, activation-crash, and cross-tenant modules. Rust: 516 passed, 0 failed. |
| P0 Docker I/O blocker | **BLOCKED, needs approval** | Docker Desktop returns `input/output error` on its containerd content store (`postgres:16-alpine` blob). A restart of Docker Desktop would fix it, but it stops every running container on this machine. Not done without approval. Pruning volumes or images was not done: they belong to other work. |
| P0 review of strict xfails | **DONE** | Converted to passing regression tests: the async-loss violation, and the promoted-standby hang (now a fast refusal). Still open and not hidden: stale-primary split brain (critical); raw database writes on a promoted standby still wait for the stale setting (availability only, the guard refuses fast). |
| P1 independent VM environment | **BLOCKED, requirement reported** | No Linux VM instance exists. Colima is installed but not running, with no Lima instance. A VM needs a Linux image download (size depends on the image chosen) and disk on this machine (about 34 GB free now). Nothing was downloaded or started. |
| P1 reproducible artifacts | **PARTIAL** | Rust release binary: identical hash on two clean builds on this host (`5189b80a…`). Python wheels, sdists, and container images were not extended in this pass. The Docker blocker prevents the container build. Independent-machine reproducibility: not verified. |
| Live staging (read-only Railway inspection) | **NOT DONE** | Not attempted in this pass. No secret values were requested or read. |
| Architecture reconciliation | **DONE** | `docs/architecture/multi-host-core.md` section 7: durability and fencing status, event-ID scope. Option C withdrawn. |

Owner decisions this pass needs: (1) approval to restart Docker Desktop to clear the blocker; (2) approval to provision the VM (image and disk);
(3) the fencing architecture choice (authority outside the database cluster: quorum coordinator, or a managed lease service); (4) review of
the staging-start exception for the fault-injection build.

Test-run note: two earlier runs shared one owner ID. Each run drops every database with its owner prefix when it ends, so a run could drop
another run's live database. One full run failed for that reason. Rerunning alone with a unique owner passed. Regression runs must use a
unique owner ID per run.


## Evaluation gate

This report records internal validation only. It is not an independent security audit, a production-readiness approval, or evidence of live staging or multi-machine verification. The dedicated multi-host PostgreSQL workflow and all exact-head checks must pass on the final PR commit before CI validation is claimed. The critical stale-primary fencing gap and the unimplemented failover/rejoin procedure remain release blockers.

## Human approval gate

No production deployment, live staging exercise, Docker Desktop restart, destructive cleanup, VM provisioning, paid service, or financial commitment is authorized by this report. The required owner decisions listed above remain pending. Keep multi-host production use disabled until those decisions, the fencing design, independent review, and deployment-specific validation are complete.
