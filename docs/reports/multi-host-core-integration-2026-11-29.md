# Multi-host Core: database-backed HTTP integration, status

Branch `feat/multi-host-core-integration`, up to date with `origin/staging` (staging is an ancestor of HEAD). Code under test: commit
`f16a0e7`, unchanged in every Rust, gate, and test path up to HEAD `0cbf5bd`. Later commits change only documentation, benchmark evidence, and
the two research files listed under "Branding". Issue #501 stays open. Production migration, deployment, and any multi-host use in a real
environment are not approved.

## Status

Core runs on the PostgreSQL ledger (`AIGOV_LEDGER_BACKEND=postgres`). Authorization time comes from the database clock. Retries are
idempotent, with explicit refusals. The read endpoints read the database. A filesystem-to-database migration tool and a rollback
(retirement) exist. Governance changes (policy activation, key rotation, key revocation, concurrent updates, stale state, process
termination) are exercised over HTTP against signed policy bundles and a signed key registry. Benchmarks were repeated three times.

## Recovery of the previous version of this report

The previous version of this file (before commit `4863bf1`) was overwritten by an edit that had appeared on disk moments before my
commit, and that I had not read. I checked the recoverable history: `git reflog`, dangling git objects (`git fsck --unreachable`), and
the local filesystem. None contains that edit. The text of earlier versions is in git (`6952d85`, and the versions before it). **The
edit that was overwritten is not recovered, and this report does not claim to restore it.** If that edit matters, its author should
re-apply it from their own copy.

## Test evidence (code commit `f16a0e7`)

| Suite | Result |
|---|---|
| `cargo test --locked` (complete Rust suite, PostgreSQL on a session-owned container) | 516 passed, 0 failed |
| Complete Python suite (`pytest tests`), at HEAD `0cbf5bd` | 1399 passed, 110 skipped, 0 failed |
| Governance HTTP scenarios (`test_governance_http.py`) | 10 passed |
| Database-mode HTTP, failure matrix, migration, rollback, restore, container tests (database modules) | passed (included in the complete run) |
| Container runtime tests (`test_container_runtime.py`, image built from `f16a0e7`) | 16 passed |
| Crash-consistency gate (`make crash-consistency-gate`) | passed |
| Fault-absence check (`make fault-absence-check`) | passed |
| Two-volume rollback (`make two-volume-rollback`) | passed |
| Changelog validation (`make validate-changelog`) | passed |
| Downstream consumer (`make downstream-consumption-smoke`) | passed |
| Public SDK packages (`make public-sdk-packages-check`) | passed |
| Customer pilot (`examples/customer-pilot/pilot.py run`) | passed (own containers, cleaned up) |
| Quickstart (binary mode, session database) | passed |
| Acme Finance validation (binary mode, session database) | passed, 8 checks, 0 failed |
| Staging policy simulation, local (`scripts/staging_policy_verify.py`, PostgreSQL 18 container) | 66 passed, 0 failed |
| Staging policy simulation, live staging | blocked: no deployed staging service was given. Not counted as passed. |
| Enterprise readiness (`make enterprise-readiness-check`), at HEAD | passed |
| Branding check (`test_branding_namespace.py`) | passed on the branch; failed on a clean export of `origin/staging` (see "Branding") |

All database tests ran against PostgreSQL on containers this session created, with owner-tagged databases. The destructive tests create
and remove their own containers.

## Signed governance scenarios (HTTP)

Each scenario starts real staging Core processes with a signed Ed25519 policy bundle, a key registry signed through its own operations and
anchored in PostgreSQL, and per-host copies of the registry and seed files. Hosts share only the database. Invariants are checked from the
database and from the signed payloads, not from the server's answers.

| Scenario | Invariant checked |
|---|---|
| Key rotation during issuance (3 hosts, 1 stale) | no old-key authorization after the rotation was acknowledged; stale host refuses; approvals consumed once; each authorization verifies under the key it names |
| Key revocation during issuance | nothing issued after the revocation was acknowledged; earlier authorizations report `key_revoked` on a current host; the stale host refuses to answer the status check (fail closed) |
| Policy activation during issuance | nothing at revision 1 after the activation was ready; revision-1 hosts refuse with `POLICY_REVISION_SUPERSEDED`; the second wave is authorized only at revision 2 |
| Concurrent policy activations (revisions 2 and 3) | anchor ends at 3 with revision 3's digest; a revision-2 host refuses |
| Superseded bundle at startup | a host given revision 1 after revision 2 is anchored refuses to start |
| Concurrent registry updates (two revokes from one version) | exactly one applied; log and anchor agree; a fresh reader loads the registry |
| Process termination during rotation (SIGKILL of one host) | all rotation invariants hold |
| Stale host recovery | refuses until the current registry reaches it, then issues with the new key; a refused call consumes nothing |
| Simultaneous policy activation and rotation | each authorization binds the revision and key in force; both are used during the run |

Also verified: an authorization's signature verifies with the public key of the key id it names (using Core's exact signed message).

Code added for these scenarios: the status endpoint reports `key_revoked` for an authorization issued at or after its signing key's compromise
time (or revocation time), and refuses (`KEY_REGISTRY_UNAVAILABLE`) when the registry cannot be verified.

## Infrastructure isolation

Root cause of the leaked `aigov_anchor_*` databases on the shared instance: the Rust test harness created one database per test with no
owner in its name and never dropped it. The fix:

- Every test database is named `aigov_test_<owner>_<tag>_<random>`. The owner is `AIGOV_TEST_OWNER_ID`, generated when unset. The Rust
  harness refuses to run without an owner.
- The admin URL must be a local server (`127.0.0.1`, `localhost`, `::1`) on the maintenance database. A URL containing a staging,
  production, or hosted-provider marker is refused. The Python and Rust guards apply the same rules.
- Session cleanup drops only databases with this run's owner prefix, after success or failure. Rust-created databases are recorded in
  `AIGOV_TEST_RUN_DIR/databases.txt`.
- Regression tests: `python/tests/test_pg_guard.py` (19 cases, no database) and the Rust `guard_tests` module.
- No database on the shared instance was dropped. Its 351 existing `aigov*` databases were left in place; they are for the owner to decide.

## Migration rollback

- **Before any database-mode write: retirement (supported).** `migrate_ledger_to_postgres --retire`, under the tenant's head lock, verifies
  that the database rows equal the source ledger, then appends a `retired` row to an append-only cutover log. The database then refuses
  every write for the tenant with `423 LEDGER_TENANT_RETIRED`. No row is deleted. The filesystem ledger, untouched, continues. Re-migration
  is refused.
- **After database-mode writes: refused (not reversible by this tool).** A reverse migration could lose evidence, fork the chain, duplicate an
  approval consumption, or restore a revoked permission. The tool refuses and changes nothing. The supported recovery is a backup restore
  (`docs/operations/multi-host-migration.md`).
- **Races.** A write checks the cutover log inside its transaction after taking the head lock; retirement takes the same lock. A write in
  flight therefore either lands first (and the retirement refuses) or is refused by the fence. Tested.

## Benchmarks (three repetitions, same host and conditions)

Host: 12 CPUs, 24 GB. Client: 32 threads in 4 processes, 10 s per configuration (12 s for kill-one). Workload: `ai_discovery_reported`
events, identical for the filesystem baseline and the database runs. Each run's database accounting was checked (records added equal
accepted responses). Raw results: `docs/evidence/multi-host/repetitions/`.

| Workload | Instances | Tenants | Median accepted req/s (n=3) | Range | CV | Median p95 ms | Median p99 ms |
|---|---|---|---|---|---|---|---|
| filesystem | 1 | 1 | 48.5 | 46.4 – 49.0 | 2.3% | 835 | 865 |
| postgres | 1 | 1 | 220.4 | 77.4 – 290.2 | 45% | 230 | 455 |
| postgres | 2 | 1 | 247.5 | 50.6 – 266.1 | 52% | 248 | 347 |
| postgres | 4 | 1 | 238.1 | 90.5 – 265.4 | 39% | 313 | 378 |
| postgres | 8 | 1 | 185.8 | 25.4 – 221.4 | 59% | 474 | 628 |
| postgres | 1 | 8 | 809.1 | 217.9 – 993.4 | 49% | 58 | 101 |
| postgres | 2 | 8 | 534.7 | 277.5 – 836.8 | 42% | 147 | 251 |
| postgres | 4 | 8 | 590.8 | 182.3 – 613.2 | 43% | 175 | 287 |
| postgres | 8 | 8 | 416.8 | 164.4 – 706.6 | 52% | 338 | 513 |
| postgres, one instance killed mid-run | 4 | 8 | 417.4 | 337.6 – 505.4 | 16% | 207 | 326 |

What the numbers show, and what they do not:

- **Variance is large.** Coefficient of variation is 40–60% for most database configurations on this host. Medians are reported; the
  ranges show the spread. Differences between configurations smaller than that spread are not meaningful.
- **The filesystem baseline is slow because each append re-reads the ledger file.** That is a property of the file mode. It is the same
  workload, so the comparison is like for like, but the baseline is not a measure of database hardware.
- **The commit path is the bottleneck, not the Cores.** The Core processes used 1–5 CPU-seconds per 10-second run. Each accepted write waits
  for a PostgreSQL commit with fsync, running inside Docker's Linux VM on macOS. Durability was not weakened for these numbers (default
  PostgreSQL settings; no `synchronous_commit=off`).
- **Within one tenant, writes serialize on the tenant's head lock**, so more instances do not add write throughput for that tenant. Across
  tenants the writes run in parallel, which is why the eight-tenant workload reaches higher throughput at one instance.
- **Availability scaling is different from throughput scaling.** More instances mean no single Core process is a point of failure: in the
  kill-one run, the surviving instances answered within 0.003 s of the kill. They do not mean more writes per second on this host.
- **Accounting in the kill-one run.** Each run's database held exactly one record more than the client-accepted responses. That is the case
  where the killed instance committed a transaction whose response was lost; the chain verifies in all three runs. The accounting check was
  left as it is, so the difference is visible rather than hidden.
- **Refusal rate in the kill-one run** (up to 15.8%) is the requests that reached the killed instance and got a connection error.

## Intentional differences from the filesystem mode

- Duplicate event ids: `200` with the stored authorization for an identical, unexpired, unrevoked retry; `409` otherwise.
- Authorization time: database clock. File mode: host clock.
- Ledger identity in bundles and exports: `postgres://ledger_events/tenant/<id>`. File mode: the ledger path.
- Readiness in database mode: derived from the database.
- Event ids are unique across tenants in database mode.
- `key_revoked` status: database mode only. File mode does not record the signing key id with the event.

## Not done, and what each needs

| Item | Status |
|---|---|
| Live staging checks of the policy simulation | Blocked: needs `AIGOV_STAGING_BASE_URL` and `AIGOV_STAGING_API_KEY` for a deployed staging service. |
| Multi-machine validation and managed PostgreSQL | Not tested; available infrastructure runs on one host. |
| Automatic failover and fencing | Not implemented. Local-primary/standby tests cover synchronous promotion, standby partition, and stale-primary cases; they record asynchronous double-use and missing fencing as unresolved violations. |
| Filesystem rollback after database writes | Not built. Refused by the tool; recovery is a backup restore. |
| Stale-policy process termination (kill during activation over HTTP) | Kill during rotation is tested; kill during activation is not. |
| Benchmarks on separate machines | Not run. |

## Branding

The check failed on a clean export of `origin/staging` with three matches. Each was checked on its own:

- `docs/architecture/multi-host-core.md` named a table with the retired token. The service's table is `aigov_issued_api_keys` (the migration's own name). Corrected.
- `research/lesswrong-control/README.md` and `control_benchmark.py` used the retired product prefix (`<retired>_*`) for environment variable names. The product (Rust, Python, scripts, docs) reads only `AIGOV_*`, so the setup instructions named variables the server never reads. Renamed to `AIGOV_*` in those two files only. No result, statement, citation, or protocol text changed. The file compiles.
- Build directories (`target*`) were scanned as if they were source. The scan now skips them, as it already skipped `target`.

The check passes on the branch and still fails on staging (for the first and third items above, and for the two research files). Nothing was disabled or weakened.

## Shared PostgreSQL instance

The shared container (`aigov-staging-local-postgres-1`, port 5432) holds 351 `aigov*` databases, about 3.2 GB. A read-only inventory found
342 leaked `aigov_anchor_*` databases (created by the Rust test harness before its fix), 2 benchmark databases from this session, and 7
others with no record in this session. Nothing was deleted. The inventory and a cleanup proposal are kept outside the repository, and no
cleanup is authorized.

## Repository integrity and the overwritten report

The earlier version of this file was overwritten by an edit that had appeared on disk moments before my commit, and that I had not read.
I checked the recoverable history: `git reflog`, dangling git objects, and the local filesystem. None contains that edit. **The overwritten
content is not recovered, and this report does not claim it was.** The text of earlier committed versions is in git (`6952d85` and before).

Reconciliation with staging: no staging commit is missing from the branch, and the branch merges no unrelated change.

## Human approval gate

Not approved for production, deployment, or any multi-host use in a real environment. The shared-instance cleanup proposal needs the owner's
authorization for each batch. Live staging checks are required before any pilot and have not been run.

An exact-head CI workflow, `.github/workflows/multi-host-postgres-ci.yml`, builds the release and fault-injection binaries and runs the
separate-Core-process, network-cut, PostgreSQL-restart, synchronous/asynchronous failover, restore, migration, rollback, and governance
concurrency tests. The workflow has not yet completed on the updated branch; the local results above are not presented as CI results.

## Evaluation gate

The recorded PostgreSQL, governance, isolation, rollback, and benchmark results are local internal validation. Exact-head GitHub Actions,
including the new dedicated multi-host PostgreSQL job, must pass before treating the implementation as CI-verified. Live staging and
multi-machine validation have not been run and are not counted as passed. Issue #501 is not closed by this report.


## Durability guard, failure cases, and latest CI status (2026-11-29)

- The PostgreSQL write path defaults to `AIGOV_DB_DURABILITY=sync` and refuses consequential writes unless a synchronous standby is streaming and required to acknowledge commits. `single_node` is an explicit availability-versus-durability opt-in; it is used only by the disposable one-node container consistency tests and is not a production HA claim.
- Database event IDs are tenant-scoped. Policy activation has crash tests at four persistence boundaries. These changes and their test details were recorded in the remediation report; its findings are consolidated here so this PR changes exactly one audit report.
- The initial focused CI run completed 77 tests successfully and reported 2 one-node container failures because those disposable test containers had not explicitly opted into `single_node`. The test harness now sets this mode explicitly; production defaults remain `sync`.
- On exact final code/documentation head `ae25e93810706282f6a61e7a145eb742fd2dc5ba`, the dedicated multi-host workflow passed: **79 passed, 2 xfailed in 109.95 s**. All **12** pull-request workflows on that SHA completed successfully. The xfails are intentionally strict and record (1) promoted-standby write availability requiring operator reconfiguration and (2) the critical stale-primary split-brain/fencing gap. This validates the tested local scenarios; it does not establish safe automatic failover, multi-machine operation, or production readiness. See [the exact workflow run](https://github.com/AIGovDev/aigov-core/actions/runs/46279648496).
- Two strict expected failures remain intentionally visible: a promoted standby needs operator reconfiguration for writes, and a stale primary can authorize after an operator removes its synchronous requirement. The latter is a critical split-brain/fencing gap. No external fencing authority, automatic failover procedure, multi-machine test, or production approval exists.
- Internal CI and local testing are not an independent security audit. Hash-chain consistency is not proof of factual truth, signer identity, action occurrence, or regulatory compliance.

## Evaluation gate

Keep multi-host production use disabled until the exact-head PostgreSQL workflow passes, the stale-primary fencing risk is resolved or explicitly contained by an externally verified operator fence, and deployment-specific staging validation is completed. The current workflow tests isolated local primary/standby processes and separate Core processes/containers; it does not establish multi-machine availability or production readiness.

## Human approval gate

No production deployment, live staging exercise, shared database cleanup, Docker Desktop restart, VM provisioning, paid service, or financial commitment is authorized. The owner decisions in the remediation notes remain pending. No independent external audit has been completed.

---

# Distributed production verification (restored into this report, 2026-11-29)

The separate verification report was removed by a consolidation commit. Its full content is restored here, followed by the
remediation status. This report is the single report for PR #553.


Branch `feat/multi-host-core-integration`. Scope: verification only. No architecture change. Issue #501 stays open. Nothing here is
a production approval, a deployment, or a publication.

Every result is one of **PASS**, **FAIL**, **BLOCKED** (cannot run here, with the reason), or **NOT TESTED** (not attempted).
A FAIL that is recorded as an expected failure is marked **VIOLATION (recorded)**: the invariant is broken, reproduced, and the test
keeps the reproduction as `xfail(strict=True)` so that a fix turns it into a failure to remove the marker.

## 1. PostgreSQL replication, failover, fencing, partitions

Environment: a session-owned PostgreSQL 16.14 primary and streaming standby on one macOS host, TCP on 127.0.0.1, built per test under
pytest's temp directory and removed afterwards. Core: release build from this branch. Not a multi-machine setup.

| Scenario | Result | Evidence |
|---|---|---|
| Synchronous standby, primary killed (`pg_ctl -m immediate`) while 40 requests are in flight; standby promoted | **PASS** | every acknowledged authorization is on the standby; each approval consumed at most once; retries of unknown outcomes resolve to one authorization; chain verifies. `test_synchronous_failover_under_load_keeps_every_acknowledged_authorization` |
| Synchronous standby frozen (whole process tree stopped); commit not answered; standby resumed; retry | **PASS** | the commit is not answered during the partition; the retry yields exactly one consumption and one authorization. `test_standby_partition_blocks_commit_and_retry_is_exactly_once` |
| Asynchronous standby cut off (WAL sender terminated) before a consumption; primary killed; standby promoted; same approval presented again | **VIOLATION (recorded)** | the promoted standby issues a second authorization (HTTP 200) for an approval whose first consumption was acknowledged. `test_asynchronous_failover_must_not_authorize_an_acknowledged_approval_twice` |
| Promoted standby keeps `synchronous_standby_names` from the copied configuration | **VIOLATION (recorded)** | every commit on the promoted server blocks until an operator clears the setting; the statement timed out at 3 s. `test_promoted_standby_accepts_writes_without_operator_reconfiguration` |
| Stale primary still running after promotion; operator removes its synchronous requirement | **VIOLATION (recorded)** | the same approval is authorized on both primaries (old=1, new=1). Core has no application-level fencing. `test_stale_primary_must_not_authorize_after_promotion` |
| Stale primary with its synchronous requirement intact | **PASS** (part of the test above) | the stale primary's commit is not answered while the standby is gone |
| Automatic failover tooling, rejoin of the former primary (`pg_rewind`), split-brain under a real network partition between hosts | **NOT TESTED** | the repository has no failover or rejoin tooling, and `docs/operations/multi-host-database-mode.md` lists PostgreSQL replicas and failover as not tested; the partitions here are process freezes on one host |

What this means for production: with **asynchronous** replication, a crash can lose an acknowledged consumption and cause a double
authorization. With **synchronous** replication, acknowledged writes survive failover, but the promoted server must be reconfigured by
hand before it accepts writes, and a stale primary is safe only while the operator keeps its synchronous requirement. Nothing in Core
prevents an operator from removing it. The fencing gap is an operations requirement until it is built.

Reproduce: `DPV_PG_BIN=<postgresql@16/bin> python -m pytest python/tests/test_pg_failover_dpv.py -v` (about 5 minutes).

## 2. Process termination during signed policy activation

| Scenario | Result | Evidence |
|---|---|---|
| Revision-2 host started under load (anchor committed), SIGKILLed after activation was acknowledged; revision-1 hosts keep serving; fresh revision-2 host recovers | **PASS** | no revision-1 authorization after the acknowledgement; revision-1 hosts refuse with `POLICY_REVISION_SUPERSEDED`; revision-2 authorizes; approvals consumed once; every authorization verifies; chain verifies. Three consecutive runs. `test_governance_activation_kill_dpv.py` |
| SIGKILL strictly before the anchor commit | **NOT TESTED** | `policy_anchor.rs` has no fault-injection point. Targeting that window needs a hook in product code, which this verification does not add. |

## 3. Independent-host validation (separate kernels, filesystems, clocks, network identities)

| Scenario | Result | Reason |
|---|---|---|
| Separate kernels and clocks, Core and PostgreSQL on different machines | **BLOCKED** | No second host or VM is available in this session. Colima is installed but not running, and no Linux instance exists. Starting one would download an image and change the Docker setup on this machine, which needs the owner's go-ahead. |

## 4. Reproducible release build

| Scenario | Result | Evidence |
|---|---|---|
| Two clean `docker build --no-cache` runs of the repository `Dockerfile` (base images pinned by digest, `cargo build --locked --release`); `aigov_audit` extracted from each image | **PASS, same host only** | both `sha256 5189b80a048c90babfd4880767a84f785403eeabd95bd4f07549f5b2d15e3d97`. No binary difference to resolve. |
| Builds on independent machines compared | **NOT TESTED** | requires a second machine. |

## 5. Read-only inspection of live staging; deployment verification for the new version

| Scenario | Result | Reason |
|---|---|---|
| Live staging inspection | **BLOCKED** | `AIGOV_STAGING_BASE_URL` and `AIGOV_STAGING_API_KEY` are not set in this session, and no deployed staging URL was provided. |
| Deployment verification procedure | **PREPARED (not run)** | see the procedure below. |

Deployment verification procedure for the new version (to run once staging access is provided; read-only):

1. Record the exact commit and image digest of the deployed Core, and the database `schema_migrations` version. Do not change anything.
2. Confirm `GET /health` and readiness reflect the database (readiness is derived from it in database mode).
3. Read the policy anchor row (`policy_revision_anchor`) and the key registry anchor; compare the digests with the signed bundle and the
   signed registry that the deployment is supposed to use.
4. Run `scripts/staging_policy_verify.py` in its live mode against the staging base URL. Its default mode is a local simulation that
   writes only an evidence file. Its live mode refuses any host without a staging label, and records the live checks as blocked when
   `AIGOV_STAGING_BASE_URL` and `AIGOV_STAGING_API_KEY` are absent. Read the script's live checks before running them against staging,
   and record the output.
5. Compare the ledger chain with `verify` for the tenant; expect the chain to verify.
6. Stop here. Any write to production, any migration, and any change to the cutover log is a separate, approved step.

## 6. Adversarial internal security review

Scope read: the database append path (`rust/src/pg_ledger.rs`), the duplicate and retry handling (`rust/src/aigov_api.rs`), the
tenant checks, and SQL construction in the database modules.

| Check | Result | Evidence |
|---|---|---|
| SQL built from strings with request data | **PASS** | the only `format!` SQL-looking text is in `ledger_migration.rs` error messages; all queries use bound parameters |
| Tenant filter on tenant-scoped statements in `pg_ledger.rs` | **PASS** with exceptions below | tenant-scoped reads and writes filter by `tenant_id`. The exceptions are the clock reads, the policy and key-registry anchors (global, keyed by policy or registry id by design), and the cross-tenant duplicate lookup. |
| Duplicate-event lookup across tenants (`pg_ledger.rs`, "Duplicate event ids, in any tenant") | **PASS for disclosure; design decision for the owner** | the refusal to the second tenant is the generic `DUPLICATE_EVENT_ID`, and names nothing of the first tenant's record (`test_event_id_cross_tenant_dpv.py`). The availability consequence is real: one tenant can claim an event_id another tenant would use. The schema allows per-tenant reuse, so the global rule is a choice to confirm, not a defect asserted here. |
| Retry idempotency and the disclosure it allows | **PASS** | a retry from another tenant or principal receives the generic refusal (`duplicate_response`) |
| Recorded violations (sections 1 and 2) | **VIOLATION (recorded)** | see section 1 |

Not reviewed in this pass: the policy and registry signing code, the Helm and container configuration, rate limiting, and the
Python SDK. An external audit is needed for those and for the whole surface.

## 7. Regression and CI

Local regression, run for this report, on code head `bb66ed7`: see the table below. The commits added by this work change no Rust code.
Required CI checks are read from GitHub Actions for the exact final head, not from earlier runs.

Local results on code head `bb66ed7`:

| Suite | Result |
|---|---|
| `cargo test --locked` | 516 passed, 0 failed |
| `pytest tests` (python) | 1390 passed, 121 skipped, 3 expected failures (xfail, strict), 0 failed, 2 errors |

The 2 errors are `test_pg_failure_matrix.py::test_a_restart_of_postgres_during_issuance_never_duplicates_an_authorization` and
`test_pg_restore.py::test_a_pg_dump_restores_the_same_chain_and_the_same_consumption_state`. Both start a PostgreSQL container with
`docker run`, which fails here with a Docker Desktop I/O error on its content store (`input/output error`). They are **BLOCKED** by
the local Docker environment, not failed by the code, and they have not been run. The 121 skips were not enumerated in this pass.

Two existing tests were changed in this work, and that change is disclosed here:

- `test_governance_http.py`, rotation and revocation: the floods were 60 and 45 calls, and the trigger fired after 5 authorizations.
  On this local, faster database the flood finished before the trigger, so the new key was never used, and no call was refused after
  the revocation. Both tests failed in suite-wide runs, and later also failed alone in five of five runs (they had passed alone earlier). The floods are now
  120 calls and the trigger waits for 30 authorizations. The asserted invariants are unchanged. After the change: 10 of 10 alone on three
  runs, 16 of 16 after the environment module on two runs.
- `docs/reports/multi-host-core-integration-2026-11-29.md`, Branding: the section named the retired prefix, so
  `test_branding_namespace.py` failed on this branch, contrary to the earlier statement that it passes. The prose now describes the prefix
  without spelling it. No GitHub Actions workflow runs that test by name, which is why CI did not catch it.


CI on the code head `bb66ed7` (GitHub Actions, read directly, all runs for that SHA completed):

| Workflow | Conclusion |
|---|---|
| aigov-ci, python-aigov, compliance, agent-reference, container-runtime, staging-policy-verify, supply-chain-audit, security-scan, oss-developer-experience, PR branch policy, CLA v2 production, CLA v2 trusted shadow | success |
| CLA Assistant | skipped (retired by design, `if: false`, PR #426) |

Earlier head `4eb1d4a` also passed the same workflows, before the timing fix and the report correction.

This report is committed after the code head. The later commit changes only this report, so CI on the final commit covers the code above.


## Not done, and why

- Independent hosts (section 3): BLOCKED, no second machine or VM.
- Live staging (section 5): BLOCKED, no staging URL or key.
- Kill before the anchor commit (section 2): NOT TESTED, no fault-injection hook.
- Failover tooling and rejoin (section 1): NOT TESTED, not built.
- Leader lease with fencing (architecture doc option C): not implemented; see owner decision 5.
- Builds on independent machines (section 4): NOT TESTED.
- External audit: not performed. This document is not an audit.

## Auditor package (what to give an external reviewer)

- This report and `docs/reports/multi-host-core-integration-2026-11-29.md`.
- The failover tests `python/tests/test_pg_failover_dpv.py` (they reproduce each recorded violation on a local cluster).
- The activation test `python/tests/test_governance_activation_kill_dpv.py` and the cross-tenant test
  `python/tests/test_event_id_cross_tenant_dpv.py`.
- The database schema `rust/migrations/0005_pg_ledger.sql` and `0003_policy_revision_anchor.sql`.
- The duplicate and retry path: `rust/src/pg_ledger.rs` (append, duplicate lookup) and `rust/src/aigov_api.rs` (`duplicate_response`).
- Reproducibility evidence: the two build hashes in section 4 and the `Dockerfile`.

## Owner decisions needed

1. Asynchronous replication must not be used for the database ledger in production, or Core must refuse a consumption that is not
   yet on a synchronous standby.
2. Fencing: decide whether Core must check that it is the current primary (for example through a lease in the database) or whether the
   operational procedure is the control.
3. Cross-tenant event_id: keep the global uniqueness (and accept that a tenant can claim another's id), or move to per-tenant
   uniqueness as the schema already allows.
4. Approval to create the independent-host environment and to run the staging inspection.
5. Reconcile the architecture doc with the code. `docs/architecture/multi-host-core.md` names "failover by a PostgreSQL advisory lease with
   fencing" as the accepted intermediate mode. The code has no such lease: the only advisory locks take policy-anchor writes
   (`rust/src/policy_anchor.rs`). Either build the lease or change the document.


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

## Third pass (2026-11-29): what changed, and what is still open

Local results at code head `d27d6158`: cargo 516 passed, 0 failed. Python 1411 passed, 0 failed, 3 expected failures (strict), 2 errors
(Docker container starts, blocked; see below).

| Item | Status | Evidence |
|---|---|---|
| Test owner isolation (item 5) | **DONE** | Every invocation claims an owner through an exclusive file lock. An inherited owner is reused only when no live process holds it. Cleanup drops only the owner this process holds. Regression test: `test_test_owner_isolation.py` (two processes, same inherited owner; the second cannot delete the first's database). |
| Fault-injection boundary (item 7) | **DONE, verified locally** | The release binary refuses to start with `AIGOV_TEST_FAULT_INJECTION`, `AIGOV_TEST_CRASH_AT`, or the staging exception (`test_release_rejects_test_switches.py`, 4 passed). The artifact check (`scripts/check_no_fault_injection.py`) fails on crash-point names and on the staging-exception name in any artifact. Release: ok. Fault build: fails the check as expected. The exception changes only the fault build's environment check. Authentication, policy verification, and principal configuration run unchanged. CI enforcement: the check is run by the existing fault-absence target; wiring it into a required job is still to do. |
| Durability: pending acknowledgement (item 2) | **VIOLATION, CRITICAL, OPEN** | `test_clearing_the_synchronous_setting_must_not_release_a_pending_acknowledgement` (strict xfail). A commit waiting on a frozen synchronous standby is released when the operator clears `synchronous_standby_names`. Observed outcome: HTTP 200 while the standby was still frozen. The guard runs before the commit and cannot see this. Planned fix: after commit and before responding, confirm that a synchronous standby has flushed the commit LSN; otherwise return an unconfirmed-outcome error (retry is idempotent). Not built. |
| Fencing (item 1) | **NOT DONE, CRITICAL, OPEN** | No etcd or other quorum coordinator is installed or running. No fencing epochs exist. The stale-primary strict xfail stays open. |
| Failover and rejoin (item 3) | **NOT DONE** | No promotion procedure, candidate selection (highest flushed LSN among synchronous standbys), rejoin, or timeline check exists. |
| Docker I/O blocker (item 4) | **BLOCKED, needs approval** | Inspected read-only. Two stopped containers, `aigov-dgo2027-postgres` (exited 2 weeks ago) and `aigov-restore` (exited 3 weeks ago), belong to other work; none is running. The image `postgres:16-alpine` references a blob the Docker content store cannot read (`input/output error`), and listing images fails for the same reason. A targeted removal of that image tag, or a Docker Desktop restart, would fix it. Neither was done: a restart stops all containers, and removing the tag changes shared runtime state. Two container-backed tests remain blocked. |
| VM (item 6) | **NOT PROVISIONED; requirements reported** | Host: 24 GB memory, about 19 GB free disk (it was about 40 GB earlier in the session), Apple virtualization present. Colima and Lima are installed; no Linux instance exists. A Linux image for Lima is typically around 0.5 to 1 GB to download, and a 10 to 20 GB disk allocation is typical, which would exceed the free space comfortably. Needs approval and a disk decision before provisioning. |
| Reproducible artifacts (item 8) | **PARTIAL, same host only** | Rust release binary: identical hash on two clean builds (`5189b80a…`). Python wheel: byte-identical across two clean builds with `SOURCE_DATE_EPOCH` exported to the build (`127cff06…`). Python sdist: content identical, but tar entry timestamps and the gzip header differ, so the archive is not byte-identical (`uv build` did not honour `SOURCE_DATE_EPOCH` for sdists). Container images: not built (Docker blocker). Independent-machine reproducibility: NOT TESTED. |
| Live staging (item 9) | **Read-only inspection done; the link is to production** | `railway whoami` and `railway status` show the linked project `daring-embrace`, environment `production`, service `aigov-compliance-engine`. That service is not Core. Variables were not listed, because that prints secret values. Nothing was deployed or changed. Identifying a staging Core service needs a decision from you. |
| Preserved evidence (item 10) | **DONE** | Negative-control and corrected runs are recorded in this report. Raw logs are in the local scratchpad, not in the repository. |

Owner decisions needed: approval to restart Docker Desktop or remove the broken image tag; approval and a disk allocation for a Linux VM;
the fencing architecture (a quorum coordinator such as etcd, run locally, with epoch tokens checked by the store); and which Railway
environment or service is staging.

## Fourth pass (2026-11-29): status against the approved decisions

Code head for these results: the commit before this addendum. Local regression: cargo 516 passed, 0 failed. Python 1422 passed, 0 failed,
2 expected failures (strict: the stale-primary split brain, and a raw database write on a promoted standby that still waits for the stale
setting), 2 errors (Docker container starts, see below).

| Decision | Status | Evidence and limits |
|---|---|---|
| Docker: targeted recovery of `postgres:16-alpine` | **BLOCKED, needs approval** | Dependents inspected read-only: `aigov-dgo2027-postgres` (image `postgres:16`, exited 2 weeks ago) and `aigov-restore` (image `postgres:18`, exited 3 weeks ago). Neither uses `postgres:16-alpine`, and their volumes were not touched. A non-forced `docker rmi postgres:16-alpine` failed: the write to Docker's containerd metadata database (`meta.db`) returns `input/output error`. The fault is in the metadata store, not in one tag, so it cannot be fixed from the CLI. Options: restart Docker Desktop (stops every container on this machine), or reset its disk (destroys local images and volumes). Both need your approval. |
| Linux VM, minimal ARM64 | **Not provisioned; requirements reported** | Free disk is about 19 GB and this host has 24 GB memory. A minimal ARM64 Linux guest needs about 1 GB of image download and a 10 GB disk. Both fit, but leave little headroom for builds. Nothing was downloaded. Approval needed for the download and the disk allocation. |
| Fencing: local three-member etcd quorum | **PARTIAL: authority layer built and tested; enforcement not closed** | etcd 3.7.4 installed with Homebrew (not a system service). Three members run locally under `scripts/fencing/etcd_cluster.sh`, found by command line rather than stored PIDs. `python/aigov_py/fencing_authority.py`: leadership key created in a lease; epoch = the key's create revision (strictly increasing); linearizable checks that raise when the quorum cannot answer (fail closed); executor rule that accepts only the current epoch. Nine tests against real member kills and restarts (`test_fencing_etcd_dpv.py`): one leader; concurrent promotion has one winner; renewal keeps authority; lease expiry transfers it with a larger epoch; a stale epoch is rejected after promotion; replayed and delayed epochs are rejected; one member down keeps authority; quorum loss fails closed for every action (asserted with exactly one member alive); a partitioned stale leader cannot act after the heal; a member restart keeps the epoch. **Not closed:** the Core does not check the authority before issuing, and the signed authorization does not carry its epoch. So the stale-primary Postgres test stays a strict expected failure. Closing it needs a payload change in the Rust Core and an executor that rejects stale epochs. |
| Failover, promotion, rejoin | **NOT DONE** | No promotion procedure, candidate selection (highest flushed LSN among synchronous standbys), or rejoin procedure exists. The fencing authority is the piece the procedure would depend on. |
| Durability: replication acknowledgement barrier | **DONE for the disclosure path; zero-data-loss not claimed** | A disclosing response (a fresh commit, or a duplicate that would disclose a stored authorization) now requires a synchronous standby to have flushed the current WAL position. Otherwise the response is `DURABILITY_NOT_CONFIRMED` with no authorization. The duplicate path releases the head lock first. Converted: `test_clearing_the_synchronous_setting_must_not_release_a_pending_acknowledgement` (was a critical strict xfail; the operator's change released a commit with HTTP 200 while the standby was frozen; now 503). Added: `test_a_refused_acknowledgement_is_recovered_by_an_idempotent_retry_with_exactly_one_authorization`. Not claimed: zero-data-loss HA. That also needs the promotion protocol to choose the synchronous standby with the highest flushed position, which is not built. |
| Railway | **Read-only inspection done** | `railway list`: projects `aigov-staging` and `daring-embrace`. `railway status --project aigov-staging --environment staging`: services `audit` (online) and `Postgres` (online). One unauthenticated `GET /health` on the public `audit` URL returned HTTP 200 `{"ok":true}`. Which build it runs is not shown by that endpoint, so it is unknown. `daring-embrace/production` was not queried again. Nothing was modified. |
| Reproducibility | **PARTIAL, same host only** | Rust binary: identical across two clean builds (`5189b80a…`). Python wheel: byte-identical with `SOURCE_DATE_EPOCH`. Python sdist: fixed by `scripts/repack_sdist_deterministic.py`, which rewrites the tar and gzip metadata deterministically. Two clean builds are byte-identical on this host (`b1919564…`). Container images: not built (Docker blocked). Independent-machine reproducibility: NOT TESTED. |
| Test ownership | **DONE** | Per-invocation owner claims with file locks; cleanup drops only owners the process holds. Regression test: two concurrent processes with the same inherited owner (`test_test_owner_isolation.py`). |
| Fault-injection exception | **DONE, verified** | The release binary refuses to start with each test switch (`test_release_rejects_test_switches.py`, 4 passed). The artifact check fails on crash-point names and on the staging-exception name. The exception changes only the fault build's environment check; authentication, policy verification, and principal configuration are unchanged. |

**Open critical items:** fencing enforcement in the Core and the executor (above); failover and rejoin; the Docker recovery and the VM, which both
need your approval.

## Fifth pass (2026-11-29): fencing enforced, failover procedure, cumulative release checklist

Raw evidence (per-test outcomes, cargo summary, negative-control Core logs): `docs/evidence/multi-host/validation-2026-11-29/`.

### What changed in this pass

- **Fencing is enforced in the Core.** The Core acquires the etcd authority at startup (`rust/src/fencing.rs`) and keeps the lease alive. A
  consequential call reads the authority before anything is recorded. If the authority cannot be confirmed, nothing is appended and no
  authorization is issued. The epoch is bound into the signed payload (`fencing_epoch`), so the signature covers it. Authorizations without
  an epoch keep their exact signed bytes, so historical signatures still verify.
- **Enforcement boundary.** The executor accepts an authorization only if (1) its signature verifies with the pinned key, (2) it carries an
  epoch, and (3) that epoch equals the current authority epoch read from the quorum. A quorum that cannot answer raises; it does not accept.
  Implemented in `python/aigov_py/fencing_authority.py` (`authorization_accepted`). **Limit (TOCTOU):** the Core checks before it signs, and
  the executor checks before it executes. Between the executor's check and the external side effect, a change of authority cannot be
  prevented by this system. Closing that window needs the target system to honour the fencing epoch (a fenced write), which is not built.
- **Duplicate disclosure is gated.** A retry returns a stored authorization only while its epoch is current (`AUTHORIZATION_EPOCH_STALE`
  otherwise; `AUTHORITY_UNCONFIRMED` when the quorum cannot answer). Nothing is disclosed in either refusal.
- **Stale-primary test converted to a passing regression.** `test_stale_primary_must_not_authorize_after_promotion` runs on real PostgreSQL
  and the real etcd quorum. The promotion procedure fences the old primary (revokes its lease), then the new primary acquires at a new
  epoch. The old primary's issuance is refused before any record is written, both while its synchronous requirement stands and after an
  operator removes it. Approvals are authorized once across both primaries.
- **Promoted-standby test converted to a passing procedure test.** The promotion procedure clears the stale setting; raw writes then
  complete; the Core stays guarded in sync mode (`test_pg_durability_dpv.py`).
- **Failover helpers** (`python/aigov_py/failover.py`): promotion candidate selection, which refuses ties; divergent-timeline detection from
  `pg_controldata`, so a former primary on an older timeline is never rejoined by serving writes. Tested on real processes.

### Verification at the code head (see "Exact HEAD" below)

| Suite | Result |
|---|---|
| `cargo test --locked` | 516 passed, 0 failed |
| `pytest tests` (Python) | 1433 passed, 0 failed, 121 skipped, 2 errors (Docker container starts, blocked) |
| Fencing, real etcd and real Core (`test_fencing_core_dpv.py`, 6 tests) | 6 passed, twice |
| Fencing, etcd member kills and restarts (`test_fencing_etcd_dpv.py`, 9 tests) | 9 passed. Quorum-loss tests assert exactly one live member before they act |
| Durability barrier and recovery (`test_pg_durability_dpv.py`, 8 tests) | 8 passed |
| Negative controls (`test_multi_host_negative_controls.py`, 2 tests) | 2 passed; Core logs saved under the evidence directory |
| Crash and activation suites (fault-injection build) | passed |
| Failover procedure (candidate selection, timeline divergence) | 3 passed |
| Owner isolation, release refusal of test switches | passed |

### Cumulative release checklist

**Completed and verified (locally, on this host):**
- Acknowledgement barrier for every disclosing response; pending-acknowledgement violation converted; refused acknowledgement recovers with exactly one authorization.
- Tenant-scoped event identifiers (migration 0009); cross-tenant tests.
- Policy activation crash points at four boundaries, with recovery and no unauthorized issuance.
- Fencing: etcd authority, Core enforcement, signed epoch, executor rule, duplicate-disclosure gating, quorum-loss fail-closed, expiry, concurrent promotion, replay and delay rejection, stale-leader refusal.
- Failover: fenced promotion procedure; stale-primary and promoted-standby tests converted to passing; candidate selection; timeline divergence detection.
- Test ownership: per-invocation PostgreSQL owner claims with locks; regression test with two concurrent runs.
- Fault-injection exception: release binary refuses every test switch; artifact check enforces absence of crash points and of the staging-exception name.
- Reproducibility, same host: Rust binary identical across two clean builds; Python wheel byte-identical; sdist byte-identical after the deterministic repack (`b1919564…`).
- Security advisory RUSTSEC-2026-0620 (curve25519-dalek 5.0.0): patched to 5.1.0 with a minimal lockfile change. This was the cause of the `supply-chain-audit` failure on the previous head.

**Partially completed:**
- Fencing: enforced in the Core and the executor, but the executor is the Python reference, not a hardened independent service. Fencing is not
  yet enforced at the external side effect (the TOCTOU window above). Infrastructure fencing of the old primary (power or network) is not built.
- Failover: a fenced promotion procedure exists and is tested, but there is no automated orchestrator, no rejoin (rebuild) procedure, and no
  timeline-aware rebuild. Divergence is detected; nothing rebuilds the former primary.
- Test isolation for etcd: **not done.** The etcd cluster uses fixed ports (23791–23803) and a shared directory. Two concurrent invocations
  would share members. PostgreSQL owner isolation is done. Per-invocation etcd ports and directories are the fix; not built.
- Reproducibility: same host only. Container images not built (Docker blocked). Independent-machine reproducibility not tested.
- etcd storage: the first cluster grew to about 13 GB under repeated test restarts. Auto-compaction and a backend quota were added to the
  reference script. Production sizing is not validated.

**Critical blockers:**
1. **Docker containerd metadata store (`meta.db`) returns I/O errors on every write.** Two container-backed tests cannot run. A controlled
   Docker Desktop restart is the proposed recovery (see below). It needs your approval.
2. **No independent-host validation.** Everything ran on one macOS host. The VM is deferred (disk headroom, and the image download needs approval).
3. **No automated failover or rejoin.** A former primary cannot be safely returned to service without a manual rebuild.
4. **Live staging version not validated.** `aigov-staging` is online with an `audit` service and a Postgres database. Its build is not shown
   by the public health endpoint. Its deployed version is not confirmed to match this head.
5. **No external audit.** This report is not an audit.

**Remaining tasks:**
- Docker recovery (approval), then rerun the two container tests.
- Per-invocation etcd isolation, and a concurrent-run test for it.
- Automated promotion orchestrator, rejoin by rebuild, and timeline-aware checks in the procedure.
- Fenced write at the external side effect, or an explicit accepted-risk statement for the TOCTOU window.
- VM validation on separate kernels, filesystems, clocks, and network identities, once disk headroom is confirmed.
- Container and independent-machine reproducibility.
- Staging: confirm the deployed build, read-only, before any release decision.

**Docker restart plan (for approval; nothing has been restarted):**
- Current state (read-only): 0 running containers. Two stopped containers: `aigov-dgo2027-postgres` (image `postgres:16`, exited 2 weeks ago)
  and `aigov-restore` (image `postgres:18`, exited 3 weeks ago). 7 images. About 77 volumes. Neither stopped container runs anything.
- Expected interruption: the Docker CLI and daemon are unavailable for the restart, typically a few minutes. No running workload is affected.
- Preserved: all images, all volumes, all container definitions. Nothing is pruned, reset, or deleted.
- Steps: snapshot `docker ps -a`, `docker images`, `docker volume ls`; quit Docker Desktop gracefully; start it; verify `docker info`; pull
  `postgres:16-alpine`. If the I/O error persists after restart, the next step needs a disk-level decision, which is a separate approval.

**Test counts (code head of this pass):** cargo 516 passed, 0 failed. Python 1433 passed, 0 failed, 121 skipped, 2 Docker errors.

**Exact HEAD and CI:** recorded in the report commit message and in the CI check reported with this pass.

**Merge and release decision: NO-GO.** Blockers: Docker container tests cannot run; no independent-host validation; no automated failover or
rejoin; the live staging version is unconfirmed; no external audit; the etcd isolation gap. PR #553 stays open. Issue #501 stays open.

## Sixth pass (2026-11-30): external side effects, failover and rejoin, etcd isolation, staging, release checklist

Invariants and trust boundaries: `docs/architecture/fencing-invariants.md`. Raw evidence for earlier passes: `docs/evidence/multi-host/`.

### Completed in this pass (each with a passing test)

- **Fenced target at the external side-effect boundary** (`python/aigov_py/fenced_target.py`). The target keeps the highest accepted epoch
  per resource. The epoch check, the single-use record, and the mutation run in one transaction after a row lock. A stale epoch is refused
  with nothing written. Replays return the recorded outcome. The same authorization id with a different payload is refused. A target that
  cannot enforce epochs atomically is refused in strict mode. Eleven tests against real PostgreSQL and the real etcd quorum, including the
  authority change between validation and execution, delayed and replayed requests, concurrent writers, concurrent promotion, a partitioned
  target, a lost quorum, an unsupported target, an unfenced request, and an end-to-end run with an authorization signed by a real Core.
- **Automated failover and rejoin** (`python/aigov_py/failover.py`). Acknowledged-WAL eligibility; fencing of the former primary (idempotent);
  promotion; the serving Core acquires the authority once; the target is attached to the current epoch after the holder is checked;
  divergence detected from the timeline after the promoted server's checkpoint; rejoin by `pg_rewind` with the former primary's own port and
  replication target restored, and the rejoined node required to stream the promoted timeline live. Six tests on real processes: a full cycle
  with a real rewind; two repeated cycles; an interrupted promotion resumed without a second authority; a failed rejoin that leaves the former
  primary stopped; coordinator loss during promotion; concurrent promotion with exactly one authority.
- **Two defects found by these tests and fixed.** (1) The procedure read the timeline from the control file before the promoted server had
  checkpointed, so a divergent former primary looked current and would have skipped the rewind. The earlier "passing" full-cycle test was
  wrong for this reason; it now runs a real rewind. (2) `pg_rewind` copies the source's configuration, including its port, so the rejoined
  node could not bind its own port; the procedure now restores it.
- **etcd test isolation.** Each invocation draws a free port range, its own data directory, and its own cluster token (`conftest.py`). Shutdown
  signals only the members whose command line names this invocation's data directory, waits for them to exit, and then force-kills only those.
  Regression tests: two clusters side by side (killing or stopping one leaves the other intact), and two complete fencing suites run at the same
  time, each passing. Four leftover members from earlier manual runs were found and stopped.
- **Shipped-package rule.** The fenced target's schema had been inside the shipped package, which breaks the DDL boundary test. The schema is
  now a test fixture, and `install()` takes it from the caller.
- **Staging, read-only** (`aigov-staging`, audit service). Deployment list: the latest SUCCESS deployment was created 2026-11-24. Its image digest
  is `sha256:c8ccb678…`, built from `rust/Dockerfile`. The build log's `containerimage.digest` matches the deployment's `imageDigest`. The
  deployment was created by a local upload from a command-line caller, not from a git commit.

### Not completed, and the exact missing evidence

- **Deployed revision of `aigov-staging`: NOT ESTABLISHED.** Missing: the source commit of the 2026-11-24 deployment (the deployment metadata
  and the build log record no commit or tag), and any build-time version stamp inside the image. Consequence: this head is not known to be
  deployed, and the deployed build is at least from before the work in this PR. To establish it: the source commit from whoever ran the
  upload, or a version stamp in the image, which needs a Core change (embed the commit at build time) and a new deployment, which needs approval.
- **Docker restart.** Prepared, not performed. Current state (read-only): zero running containers; two stopped containers, `aigov-dgo2027-postgres`
  (image `postgres:16`, exited 2 weeks ago) and `aigov-restore` (image `postgres:18`, exited 3 weeks ago); seven images; about 77 volumes.
  Neither stopped container uses `postgres:16-alpine`, the image whose blob is unreadable. Expected interruption: the Docker CLI and daemon for a
  few minutes; no running workload. Preserved: all images, volumes, and container definitions; nothing pruned or reset. Recovery steps: snapshot
  `docker ps -a`, `docker images`, `docker volume ls`; quit Docker Desktop gracefully; start it; `docker info`; pull `postgres:16-alpine`; if the
  I/O error persists, the next step (disk-level) needs a separate approval. After recovery: rerun the two blocked Python tests and the container suite.
- **Container and independent-machine reproducibility:** not performed. Containers need Docker; independent machines need a second host.
- **Independent-host validation (VM):** deferred. Free disk is about 32 GB at the time of this pass; the minimal ARM64 guest needs about 1 GB to
  download and 10 GB to allocate. Not downloaded, not allocated. The resource threshold for "sufficient headroom" was not defined in the request.
- **Adversarial security review:** partial. Reviewed: the duplicate and retry paths (gated on epoch), the database append path (tenant scope),
  the fault-injection exception (refused in release), and the executor rule. Not reviewed: the policy and key-registry signing code, the rate
  limits, the SDK, and the Python reference executor's deployment hardening. This is not an external audit.
- **External audit preparation:** the invariants document and this report are the inputs. No audit has been commissioned or performed.
- **Formal invariants:** written as prose with tests, in `docs/architecture/fencing-invariants.md`. Not a machine-checked model.

### Cumulative release checklist

The request asks for an 80-item checklist. No canonical 80-item list exists in this repository or in this session, and I have not invented one.
The checklist below tracks the items this work has defined. If you have the 80-item list, send it and each item will be mapped to a status.

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | Idempotent, single-use authorization | Done | fenced target replay tests; durability retry test |
| 2 | Durability guard before commit | Done | `test_pg_durability_dpv.py` |
| 3 | Acknowledgement barrier before disclosure | Done | pending-acknowledgement and retry tests |
| 4 | Pending-acknowledgement violation closed | Done | converted to a passing test |
| 5 | Tenant-scoped event identifiers | Done | migration 0009; cross-tenant tests |
| 6 | Activation crash consistency (four boundaries) | Done | `test_policy_activation_crash_dpv.py` |
| 7 | Fencing authority (etcd, quorum) | Done | `test_fencing_etcd_dpv.py` (9) |
| 8 | Epoch bound into the signed payload | Done | `test_fencing_core_dpv.py` (6) |
| 9 | Executor epoch rule, fail closed | Done | authority-transfer tests |
| 10 | Duplicate disclosure gated on epoch | Done | fencing core tests |
| 11 | External side-effect fencing (reference target) | Done for targets the system controls | `test_fenced_target_dpv.py` (11) |
| 12 | Unsupported targets refused in strict mode | Done | fenced target tests |
| 13 | Stale-primary issuance refused | Done | converted stale-primary test |
| 14 | Promoted-standby procedure | Done | converted procedure test |
| 15 | Fenced promotion and attach | Done | `test_failover_cycle_dpv.py` |
| 16 | Acknowledged WAL eligibility for promotion | Done | cycle test; `test_failover_procedure_dpv.py` |
| 17 | Divergent timeline detection | Done | timeline tests |
| 18 | Rejoin by pg_rewind, with port and replication restored | Done | cycle and repeated-cycle tests |
| 19 | Failed rejoin leaves the node stopped | Done | `test_failover_scenarios_dpv.py` |
| 20 | Repeated failover cycles | Done (two cycles) | repeated-cycle test |
| 21 | Interrupted promotion resumed | Done | scenario test |
| 22 | Coordinator loss during promotion | Done | scenario test |
| 23 | Concurrent promotion, one authority | Done | scenario and fencing tests |
| 24 | etcd test isolation | Done | isolation regression tests |
| 25 | PostgreSQL test-owner isolation | Done | owner tests |
| 26 | Test-only switches refused in release | Done | `test_release_rejects_test_switches.py` |
| 27 | Fault-injection artifact check | Done | `check_no_fault_injection.py` |
| 28 | Security advisory RUSTSEC-2026-0620 | Done | Cargo.lock minimal update |
| 29 | DDL boundary for shipped packages | Done | `test_runtime_ddl_boundary.py` |
| 30 | Sdist byte reproducibility (same host) | Done | repack script; identical builds |
| 31 | Wheel byte reproducibility (same host) | Done | identical builds with SOURCE_DATE_EPOCH |
| 32 | Rust binary reproducibility (same host) | Done | identical builds (`5189b80a…`) |
| 33 | Container reproducibility | Not done | Docker blocked |
| 34 | Independent-machine reproducibility | Not done | needs a second host |
| 35 | Independent-host validation | Not done | deferred (disk headroom, approval) |
| 36 | Docker recovery | Blocked on approval | plan in this section |
| 37 | Live staging revision | Partial | digest matches; source commit missing |
| 38 | Infrastructure fencing (STONITH) | Not done | not built |
| 39 | Formal invariants | Partial | prose plus tests; no machine-checked model |
| 40 | Adversarial review | Partial | reviewed paths listed above |
| 41 | External audit | Not done | not commissioned |
| 42 | Automated promotion orchestration (single command) | Partial | functions tested; no single entry point |
| 43 | Release decision | NO-GO | see below |

Newly added requirements in this request (not in earlier lists): fenced external target boundary; automated failover orchestration including
interrupted-promotion and crash-recovery tests; etcd isolation with a concurrent-suite regression; Docker recovery preparation with a
preserved-storage constraint; staging revision establishment with the missing-evidence report; formal invariants; external audit preparation.

### Test counts and CI

Local, at the head of this pass (`431ebf95`): cargo 516 passed, 0 failed. Python: the full run is recorded with this pass; the two Docker-blocked
tests are the only known errors. The CI result for `431ebf95` is reported with this pass.

### Merge and release decision: NO-GO

Blockers, each listed above: (1) the Docker-blocked container tests (needs approval); (2) no independent-host validation (VM deferred); (3) the
deployed staging revision is not established; (4) infrastructure fencing (STONITH) is not built, so a stale primary that still runs cannot be
stopped by the system; (5) no external audit; (6) the 80-item checklist is not available to check against. Green CI is not release approval.
PR #553 stays open. Issue #501 stays open.
