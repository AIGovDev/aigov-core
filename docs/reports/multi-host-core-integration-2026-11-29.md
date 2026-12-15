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

### Original seven-item checklist — current status at this report revision

Statuses are binary. **HOTOVO** means the stated acceptance criterion has evidence; **NEHOTOVO** means the full criterion is still open. Historical pass notes above describe earlier revisions and are not current status.

| # | Acceptance criterion | Status | Evidence / remaining blocker |
|---|---|---|---|
| 1 | Repeat measured HTTP and PostgreSQL-ledger benchmarks; validate accounting; preserve raw results and environment metadata. | **HOTOVO** | Repeated HTTP/PostgreSQL workload runs and raw evidence are in `docs/evidence/multi-host/repetitions/`; correctness is checked against accepted responses and ledger rows. Results are synthetic, single-host, and high variance; they do not establish production capacity. |
| 2 | Validate distributed authorization across hosts; make policy, approval consumption, deduplication, and ledger write atomic; keep replicas restricted until safe. | **NEHOTOVO** | The PostgreSQL HTTP lifecycle and fencing/reference-target code exist and pass CI. The acceptance criterion still requires independent host/network identities and managed-PostgreSQL validation, which have not been run. The one-replica Kubernetes guard remains required. |
| 3 | Test replay, concurrent writes, policy/key races, process/database crashes, recovery, partitions, and failover. | **HOTOVO** | Exact-head dedicated CI run [#46371105035](https://github.com/AIGovDev/aigov-core/actions/runs/46371105035) passed **107 tests** in **192.02 s** on real Core processes, PostgreSQL, etcd, and a container within one Ubuntu 24.04 runner. This does not count as independent-host validation. |
| 4 | Independently build the same commit and compare artifacts and environment records. | **HOTOVO** | PR #537's cross-runner workflow builds the Rust release binary and Python wheel on two clean Ubuntu 24.04 runners and compares environment manifests and artifact bytes. PR #537's exact head `4e2431702343aa8cbfe1eb397d78917fc9d1f6e0` passed its cross-runner reproducible-build workflow [#46372457643](https://github.com/AIGovDev/aigov-core/actions/runs/46372457643): two clean Ubuntu 24.04 runners produced byte-identical Rust release binaries and Python wheels, with matching environment manifests. |
| 5 | Verify evidence offline against an independent checkpoint; test tampering/continuity and cross-organization trusted-key management/exchange. | **NEHOTOVO** | Existing offline verification, tamper rejection, chain continuity, and Ed25519 attestation remain implemented. A new two-registry test now exercises explicit root pinning, signed-log exchange, key rotation, historical verification, revocation, wrong-root rejection, and log tampering. This is an internal simulation, not independent validation with another organization or a deployed exchange process. |
| 6 | Define formal security invariants, verify the model, and connect it to implementation behavior. | **NEHOTOVO** | TLC now checks a richer bounded model (single-use approval, atomic consumption/ledger agreement, policy/key/node/epoch binding, retry stability, authority transfer, and revocation). A shared scenario is also exercised by a real-process HTTP test. The test is a bounded conformance example, not a refinement proof or equivalence between the model and all Rust executions. |
| 7 | Render and install the Helm chart; enforce one replica until multi-node operation is validated. | **HOTOVO** | The chart's one-replica guard and `Recreate` strategy are covered by the `kind` install/health workflow in PR #537. Keep that restriction while item 2 is NEHOTOVO. |

### Verified CI evidence and status

- On PR #553 code head `c783d7167af3c61be71d6b05141bb2ee720c09dd`, all 11 unique PR workflows succeeded. The dedicated PostgreSQL authorization/failover workflow passed **107 tests in 192.02 s** ([run](https://github.com/AIGovDev/aigov-core/actions/runs/46371105035)).
- On the report-only predecessor `86de5bb42dd952583f04a6f459e10b45a249bbb2`, all 11 unique workflow names succeeded. Its dedicated workflow passed **107 tests in 158.31 s** ([run](https://github.com/AIGovDev/aigov-core/actions/runs/46372953266)).
- PR #537 exact head `4e2431702343aa8cbfe1eb397d78917fc9d1f6e0` passed all 15 PR-triggered workflow runs, including Clippy, Rust tests, security/supply-chain scans, Helm `kind` installation, benchmark workflows, and independent reproducible builds.
- These are internal automated validations. They do not constitute an independent security audit or physical multi-host/managed-PostgreSQL validation.

**Current decision: NO-GO for multi-node production.** Checklist items 2, 5, and 6 are **NEHOTOVO**. Keep the Kubernetes one-replica guard. The deployed staging source revision is unconfirmed; no independent external audit is claimed. PR #553 remains open; green CI is not production approval.

## Seventh pass (2026-11-30): infrastructure fencing, build revision, staging provenance, canonical checklist

The canonical 81-item checklist is `docs/release/production-readiness-checklist.md`. This section records what changed; the checklist records status per requirement.

- **Infrastructure fencing** (`python/aigov_py/infra_fencing.py`): a provider-independent interface (fence, confirm) with a local-process reference that
  stops the former primary and confirms both that the process is gone and that its port refuses connections. The promotion procedure requires a
  confirmed fence after the authority is revoked and before promotion. Application fencing is not treated as physical fencing. Eight tests on real
  processes, including provider faults injected in the confirmation path: a failed command, a partitioned control channel, a delayed confirmation
  (accepted within the deadline, refused beyond it), an ineffective fence, a restarted former primary (fenced again), and an interrupted promotion.
  A provider integration is not built.
- **Build revision reporting**: `/health` now reports `build_revision`, compiled from `AIGOV_BUILD_REVISION` (default `unknown`). Both Dockerfiles
  take the revision as a build argument and record it as an OCI image label; the container CI passes the commit SHA. Verified: a binary built with a
  known revision reports it on `/health`.
- **Staging provenance** (read-only): the 2026-11-24 deployment has no recorded source commit. The image digest matches the build log. A staging
  commit (`dee31373`) is 22 seconds before the deployment, which is a timing candidate only, since a local upload can include uncommitted changes.
  Recorded as **provenance unverified**. Missing evidence: the uploaded commit or archive hash, or a build revision stamp in the image.
- **Docker**: unchanged. Zero running containers. Two stopped containers (`aigov-dgo2027-postgres`, `aigov-restore`), 77 volumes. Restart still
  needs owner approval. Preserved: images, volumes, container definitions.
- **Regression at code head `31c74014`** (includes the work above): cargo 516 passed, 0 failed. Python 1467 passed, 0 failed, 121 skipped, 2 errors
  (Docker-blocked container tests).

Merge and release decision: **NO-GO**, unchanged. PR #553 stays open; issue #501 stays open.

## Eighth pass (2026-11-30): remaining implementation and verification gaps

Scope: the canonical checklist items G03, G05, G08, G13, R05, R06, R10, F11, R11 (IDs unchanged). Nothing merged, published, deployed, or
closed. Docker restart and the VM remain gated and deferred. No Railway change. No paid audit. No production signing key.

### What changed

- **G05 distributed OIDC.** `python/tests/test_oidc_distributed_dpv.py` (6 tests). A loopback controlled issuer serves a JWKS and signs RS256
  tokens with keys generated per run. Two Core processes share one database. Verified: concurrent single-use authorization across cores;
  issuer, audience, and expiry mismatches refused on both cores; JWKS rotation (refused before publication, accepted after); workload
  impersonation and workload approval refused; a principal removed from the rules is refused after restart. The gate-only tests do not
  establish this. The issuer is controlled, not a production identity provider.
- **G03 trust root (partial).** `python/tests/test_trust_root_lifecycle_dpv.py` (4 tests): rolled-back log refused (`anchor_log_behind`),
  substitution under another root refused (`request_signature_invalid`), tampered exchanged event refused, eight concurrent consumers agree.
  Root rotation of the trust root itself and retirement of a stale root are not tested. G03 is not complete.
- **G08 SDK compatibility.** `scripts/sdk/downstream_check.py` run against the installed wheel `aigov_py-0.2.1` under Python 3.10.22,
  3.11.16, and 3.12.1. Each run: all six PostgreSQL checks passed, and with a live three-member etcd cluster the three authority checks
  passed. Nothing beyond these three versions is tested.
- **R05/R06/R10 formal.** A defect in the fencing model was found and corrected. Its first "no error" result was vacuous, because the fence
  precondition made authority unacquirable. Reachability probes now show every procedure step reachable. Corrected procedure model: 2,783
  states, depth 21, no error. Negative control and mutants M1 (epoch guard removed, violates `MonotoneApply`) and M2 (fencing ignored,
  violates `AtMostOneWritablePrimary`) are detected. The approval-ledger model was re-run from the branch renderer (15,680 states, no error)
  and its consumption is reachable. Evidence and the correction note are in `docs/evidence/formal/2026-11-30/`. The correspondence document is
  `docs/architecture/formal-correspondence.md`. R06 remains incomplete: no trace from TLC is replayed through Rust or Python.
- **G13 adversarial review.** Internal self-review only, as recorded in `docs/audit/adversarial-review-2026-11-30.md`. This pass found no
  new defect in the OIDC or trust-root code. It is not an independent review.
- **F11 provider adapter.** `python/aigov_py/fencing_gcp.py` implements the `InfraFencer` contract for Compute Engine. It confirms only on
  status `TERMINATED` and fails closed otherwise. `python/tests/test_fencing_gcp_adapter_dpv.py` (5 tests) runs against a simulated client.
  No GCP call was made and nothing was provisioned.
- **R11 keyless provenance.** `.github/workflows/release-provenance.yml` is manual dispatch only and has not been run. Its actions are not
  yet pinned to SHAs. `docs/release/keyless-provenance.md` gives the verification steps and limits.

### Checklist

Statuses and counts are in `docs/release/production-readiness-checklist.md`. Counts: 54 locally verified, 2 implemented, 10 blocked,
7 incomplete, 1 pending, 7 not started; total 81; independently verified 0.

### Regression and CI

- Code head for the regression: `93ec60a2`. Python: 1495 passed, 121 skipped, 2 errors (Docker container pulls blocked, not test failures).
  Rust `cargo test --locked`: 516 passed, 0 failed, 40 ignored.
- A defect was found by the regression, not by review: `test_one_coordinator_member_down_keeps_authority_and_epoch` failed in about half of
  isolated runs. The cause was the fencing retry budget of TTL/2 (1.5 s at TTL 3 s) against an etcd leader election measured at 1.1 to 1.6 s
  after a leader kill. Issuance was refused, which is fail-closed, but the availability claim was false. The budget is now 2/3 of TTL
  (`rust/src/fencing.rs`). The test passed 6 of 6 isolated runs after the change, and the full fencing file passed 7 of 7. This is a
  small sample and not a reliability guarantee.
- The formal-invariants workflow now also checks the fencing procedure model, its negative control, and both mutants (commit `93ec60a2`).
- A formal-scenario test failure seen before rebasing was fixed upstream by `1a9f8c34`; it passes on the rebased tree.
- CI on `67e7b6c5` (code head): all 14 completed runs succeeded, including `Multi-host PostgreSQL authorization` (the multi-host, etcd and OIDC
  tests), `Formal invariants`, `python-aigov`, `container-runtime`, `security-scan` and `supply-chain-audit`. `CLA Assistant` was skipped.

Merge and release decision: **NO-GO**, unchanged. PR #553 stays open; PR #537 is not merged by this work; issue #501 stays open.

## Ninth pass (2026-12-01): remaining locally executable requirements

Scope: G03, G13, R06, R10, R11, F11, T08, and the regressions they exposed. Nothing merged, published, deployed, or closed. Docker restart,
the VM, Railway, and the paid audit were not touched. PR #553 and PR #537 stay open. Issue #501 stays open.

### Newly completed

- **G03 trust-root lifecycle.** Eleven rotation tests (history under the retired root accepted; retired-root signature after its cutoff
  refused; lowering the cutoff, removing a root, and an unpinned key all refused; truncated last line and an unanchored event after a crash;
  concurrent verification by threads and by separate processes). Mutation controls for the cutoff, the anchor check, and the signature check.
  The PR #514 lineage suites ran again: 84 passed, and the seven PostgreSQL registry tests passed on a disposable database.
- **G13 internal review, second pass.** Paths P1 to P18, each with a negative control. See `docs/audit/adversarial-review-2026-12-01.md`.
  This is internal self-review. It is not an external audit (G15 is blocked).
- **R06 and R10 shared traces.** The fencing, approval-ledger, and WAL-acknowledgement models were checked with TLC, with raw output saved.
  Their complete graphs were exported. Traces are walks of those graphs, and each step is an edge or a disabled probe. They are replayed on
  real components: an etcd quorum, a PostgreSQL pair, and real Core processes. Each step is compared on outcome and state. The correspondence
  is documented in `docs/architecture/formal-correspondence.md`. No refinement proof is claimed.
- **F11 GCP adapter.** Sixteen simulated-provider tests (permission denial, timeouts, delayed and failed shutdown, recreated instance,
  unexpected restart, ambiguous statuses, stop timeout). The adapter confirms only TERMINATED for the configured instance id. No GCP call
  was made.
- **R11 keyless provenance.** Every action pinned to a commit SHA; least-privilege jobs; an offline pipeline run in a clean clone; a verifier
  with a negative control per property. The signer-identity check has not run on GitHub.

### Improved (already verified, changed here)

- **H03.** The commit of a consequential write no longer waits inside PostgreSQL without a timeout (defect A12). With the standby frozen the
  request gets DURABILITY_NOT_CONFIRMED at the configured timeout, with no disclosure.
- **G05.** An optional per-rule client restriction for human rules. The default is unchanged.
- **R05.** Invariants checked for the faithful models and every mutant; raw output saved.

### Defects found and fixed in this pass

- **A9.** A boolean epoch was accepted by the executor's acceptance rule. Negative control fails before the fix.
- **A10.** The fencing retry budget (TTL/2) was shorter than an etcd leader election (measured 1.1 to 1.6 s). Found by the full regression.
  Fixed to 2/3 of TTL.
- **A11.** `rejoin_as_standby` wrote into a running primary's data directory before refusing. Found by a shared-trace replay. Fixed; the
  regression test fails on the previous code.
- **A12.** The synchronous commit of a consequential write had no timeout. Found by a shared-trace replay. Fixed: the commit is local, and
  the bounded barrier is the only standby wait. The regression trace fails on the previous code.

### Test-harness defects fixed (not product defects)

- The first formal run of the fencing procedure was vacuous (the precondition blocked the first acquisition). Corrected; reachability probes
  now guard against it.
- Replay adapters counted a replayed authorization and a no-op advance as acceptances. Corrected to the model's meaning.
- The WAL replay's teardown could not stop a frozen standby. The fixture now resumes it first. The fencing and approval replays now release
  their clusters and Cores after each trace.

### CI findings (this branch)

- **Helm chart on kind.** The kind action defaulted to kindest/node v1.18.2, which does not start kubelet on the current runner. Pinned kind
  v0.33.0 and node v1.36.4 by digest. The first cluster start then passed. The Core refused to start because the chart did not supply
  `AIGOV_PRINCIPALS_JSON` and did not map its API keys to a tenant. Both are now required values, and the render fails with the reason.
  The Core also needs its allowlist (`AIGOV_API_KEYS`); the chart now derives it from the key map. The kind job then passed on
  `b35fe7cf`: rollout, `/health` build_revision, readiness, and the in-cluster refusals.
- **Multi-host PostgreSQL authorization.** The etcd package install failed: the runner's package mirror served it at 19 kB/s, then 503. The
  job now downloads etcd 3.4.30 from the upstream release, verified against the published SHA-256. Its test run then failed for two
  reasons: `cryptography` was not installed (the OIDC suite imports it), and the quorum tests counted etcd members from a `ps` listing
  that the runner truncated. Both fixed. The job passed on `a105cb52`, with the new suites included.

- **python-aigov (branding check).** Fails on the pull-request merge with `staging`, not on this branch. `staging` at `4064c7be` (PR #561)
  carries the retired brand token in eleven files, including `python/pyproject.toml`. This branch has no occurrence. The owner of that change
  must remove the token. Nothing on `staging` was edited from this branch.

### Verification

- Python regression on the final head `6bb1732f`: 1604 passed, 113 skipped, 1 failed, 2 errors. The failure is
  `test_two_concurrent_runs_with_the_same_inherited_owner_do_not_delete_each_other`: it passed alone twice and failed in the full run, not
  diagnosed. The two errors are Docker container pulls (T10). The branding check passes on this head: the owner's commit `bf6dc51a` removed
  the retired token from this branch, and `staging` still carries it.
- `cargo test --locked`: 517 passed, 0 failed, 40 ignored.
- Trace consistency: each committed trace file regenerates identically from its committed graph.
- Background leak: an earlier full run left PostgreSQL servers running, and the disk filled. Those servers were stopped, the fixture teardowns
  were fixed, and a later full run ended with no processes left.
- CI on the final head `6bb1732f`: multi-host PostgreSQL passed; python-aigov passed; `compliance` failed. The gate requires exactly one
  docs/reports change per PR, and the PR diff against `staging` changes three (this pass's report, and two reports changed by `bf6dc51a`).
  The kind job passed on `b35fe7cf`, the last chart change. Final-head CI is not green (T15).
- The owner's commit `bf6dc51a` also committed the generated file `python/aigov_py.egg-info/SOURCES.txt`.

Merge and release decision: **NO-GO**, unchanged.

## Tenth pass (2026-12-01): final PR remediation

Scope: the remediation request on PR #553 (compliance gate, owner-isolation flake, branding, generated metadata, resource isolation, release
preparation, residual risks, final acceptance). Nothing merged, published, deployed, or closed. Docker was not restarted, and no VM, cloud
resource, Railway deploy, paid audit, or production signing key was involved. PR #553, PR #537, and issue #501 stay open.

### Compliance gate (one canonical report)

- The gate's script on the current head reports one changed report: this file. The other two (`aigov-cli-distribution-compatibility.md`,
  `hf-space-mcp-tool-name-fix-2026-12-01.md`) differ from `staging` only by the namespace rename that the gate's own normalisation ignores.
- Those two versions were not restored to `staging`: the `staging` text reintroduces the retired token. The owner's wording is kept. The
  original text remains in `staging` history (commit `4064c7be`). The owner should confirm that the altered historical wording is acceptable.
- Hosted `compliance` on `6bb1732f` had failed with "no basename" (a `docs/reports` change count of three). On the current head the count is one.

### Owner-isolation test `test_two_concurrent_runs_with_the_same_inherited_owner_do_not_delete_each_other` (T04)

- Root cause, reproduced: the disk filled during a full run. The child's first write, `CREATE DATABASE`, failed with `No space left on device`
  and the child exited before printing its owner. The test kept only the first line. It now reports the child's full output, status and pid.
- Changes: passed runs remove their temporary directories at session end (pytest's `tmp_path_retention_policy = "failed"`); a session refuses to
  start under 8 GiB free (the check is skipped for nested runs that the parent has already checked); port ranges for etcd are reserved by lock.
- Before the retention change, each full run left about 6 GB of PostgreSQL and etcd data. Run 6 then failed four fencing tests (nested
  invocations refused at 6.3 GB free; `initdb` and `pg_basebackup` failed; etcd quorum did not form). Run 7 with the change passed.
- **Not resolved in general.** In a 12-invocation stress (3 rounds of 4 parallel invocations of the owner, etcd, and trace suites), 10 invocations
  passed and 2 failed: one etcd quorum did not form (one member alive), and one Core exited at start with no etcd quorum. Their logs show
  `no space left` from etcd while writing its WAL, on a volume at 98 percent use. The cause is probably the host's disk, but this is not
  reproduced in isolation. T02 and T04 are therefore reclassified to Incomplete.
- No leftover PostgreSQL, etcd, or Core process remained after any round.

### Branding and generated metadata

- The retired token is absent from this branch (`test_branding_namespace.py` passes). `staging` still carries it in eleven files (PR #561 merged).
  Coordinating that change belongs to its owner; nothing on `staging` was edited.
- `python/aigov_py.egg-info/` (generated by the setuptools build) is removed from the index: six files. `python/*.egg-info/` is ignored.

### Residual risks (adversarial review, pass 10)

The ten residuals are classified in `docs/audit/adversarial-review-2026-12-01.md`. Locally resolved: none complete. R-9 is partly resolved
(approval revocation replayed with a negative control; key rotation, policy activation, and leader transfer remain). External: R-1, R-3, R-5.
Owner decisions: R-2, R-6, R-7, R-10. Accepted by design: R-8. R-4 is resolved locally for OIDC and the chart; image provenance depends on R-11.
No production-grade STONITH and no full refinement proof is claimed.

### Keyless provenance

The offline pipeline ran in a clean clone of `89c067ba`: the Core binary, 323 Rust and 39 Python SBOM components, checksums, and the verifier
passed. The workflow has not run on GitHub, and the signer-identity check has not run.

### Verification on the code head `e97397fd`

- Python: 1629 passed, 116 skipped, 0 failed, 2 errors. The errors are Docker container pulls (T10). Every skip is a named environment gate.
- Rust: `cargo test --locked` 517 passed, 0 failed, 40 ignored (unchanged since `a0971eeb`).
- Approval replay: 5 passed, including the revocation scenario and its negative control.
- CI on `a4784dda` (the previous head): Multi-host PostgreSQL authorization failed. The cleanup sweep sent SIGTERM to the step's own shell after
  the tests passed (exit 143). The owner token was set for the whole job and shared across the run's jobs. Fixed in `e97397fd`: no job-wide
  owner, and ancestor processes are never swept. The other workflows on `a4784dda` passed, and `CLA Assistant` was skipped.
- The final head's CI result is in the pull request and the checklist.

Merge and release decision: **NO-GO**, unchanged. Blockers: final-head CI on the exact head, the owner decisions above, the external items, and
the T02 and T04 host-disk condition.

## Eleventh pass (2026-12-01): isolation, storage, reproducibility and signing on CI runners; integration with PR #537

Scope: the infrastructure validation request for PR #553. Nothing merged, published, deployed or closed. PR #553, PR #537 and issue #501 stay
open. No Docker Desktop restart, no VM, no Railway, no paid audit, no production signing key. Every heavy test ran on a GitHub-hosted runner, not
on the developer machine.

### What was verified, and by which run

- **Container-backed tests (D10, T10).** The multi-host job on `9bdbdf46` (run 46722028995) passed 217 tests with 0 skipped. That group includes
  `test_pg_restore.py` (pg_dump restore), the PostgreSQL restart test in `test_pg_failure_matrix.py`, and `test_pg_containers.py`. The local Docker
  errors do not apply on the runner.
- **Concurrent isolation (T04, T02).** `concurrent-isolation-ci.yml` runs 24 concurrent invocations per run (3 rounds of 4, then one round of 12),
  each with its own owner token. Measured before any test: storage and inodes on the runner. Checks per run: 27 distinct owner tokens; a sentinel
  owned by another session survives every cleanup; no leftover PostgreSQL, etcd, or Core process; a SIGINT mid-run exits 2; a failed setup exits
  1; a 256 MiB tmpfs refuses to start (exit 4, the storage message). Results: 7 of 8 runs passed 24 of 24 on the final code and earlier code.
  Run 46748148386 had two invocations fail with `pg_ctl: could not start server` (the 60 s wait) at load 11 on 4 vCPUs, with 87 GB disk free.
  This is contention, not storage and not the owner-isolation test, which passed in every run. T02 stays incomplete for that reason.
- **Cleanup defects found and fixed.** Every fencing run reported its three etcd members as leaked, because the cluster was stopped after the
  leak sweep, and the stop only sends SIGTERM. The sweep now stops the cluster first and waits for its members to exit. The sweep could not read
  command lines on macOS (no `/proc`), and it reported Python's resource-tracker helper. Both fixed. Verified: the fencing suite passes with no
  reports, and the full suite reports no leaked processes.
- **Process-gate defect fixed.** The stress job reported success while two of its invocations had failed, because its gate checked only leaks
  and ownership. A failed invocation now fails the job. Earlier "success" conclusions on that job did not show that every invocation passed; the
  totals in each run's log do.
- **CI defect fixed (Multi-host, run on `a4784dda`).** The job-wide owner token was inherited by every step's shell, so the cleanup ended the
  step's own shell (exit 143) after the tests passed. The token is no longer set for the job, and ancestor processes are never swept.
- **Reproducibility (R08, R09).** `reproducibility-ci.yml` builds the same commit on two separate fresh runners. The Core binary (built in the
  digest-pinned `rust` image), the wheel and the sdist are byte-identical. The container image IDs differ. The layer comparison shows layers 2 to 4
  differ, and the recorded build history is identical. The runtime stage's `apt-get update && apt-get upgrade` takes package versions at build
  time. That is the likely source; it is inferred from the layer positions and is not yet proven by extracting the layer contents. The fix needs a
  decision (pin a Debian snapshot and exact versions, or accept image non-reproducibility). The job stays red until then.
- **Keyless signing (R11, L09).** `keyless-signing-ci.yml` attests disposable artifacts (binary, wheel, sdist, SBOMs, SHA256SUMS) with Sigstore
  keyless identity, and verifies each one against this workflow as signer and this exact commit. Three negative controls are refused: a modified
  file, a wrong source commit, and a wrong signer workflow. Passed on `e47b0780`, `251e11fa` and `13b84dd1`. No production artifact was attested,
  and no production key exists.
- **Branding.** This branch has no occurrence of the retired token. `staging` still has nine files; seven are functional (a second console entry
  point and its test, environment variables read by a research script, MCP tool names in a document, a table name), and two describe the
  migration. A text-only correction on `staging` would change behavior, so none was made. The owner decision (remove, allowlist, or separate
  package) is in `docs/audit/adversarial-review-2026-12-01.md`. The branding test failed once on this branch because a new sentence named the
  token; that sentence was rewritten, and the test passes.
- **Residual risks.** Each of R-1 to R-10 has a classification and, for the owner items, alternatives, consequences and a recommendation (same file).
  R-9 is only partly resolved: approval revocation is replayed with a negative control. `RotateKey`, `RevokeKey`, `ActivatePolicy` and
  `TransferAuthority` exist in `formal/ApprovalLedger.tla` and its graph, but the replay does not yet drive them through the real key registry,
  the policy activation API, or the Core's authority. This is not done, and no unverified trace was added.

### PR #537 integration assessment (not merged, no branch changed)

- PR #537: draft, 61 files, +3083/-206, base `staging`, head `feat/production-readiness-hardening` (`4e243170`).
- Overlap with this branch: 18 files, including the PostgreSQL ledger (`rust/src/pg_ledger.rs`, `db.rs`, `aigov_api.rs`, `bundle.rs`,
  `ledger_view.rs`), `formal/ApprovalLedger.{tla,cfg}`, `formal/approval-ledger-scenario.json`, the Helm deployment template, the Dockerfile, and
  `.github/workflows/formal-invariants.yml`.
- Migrations: this branch adds `0006` to `0009`. PR #537 adds none, so there is no number collision now.
- Trial merge (in a throwaway clone; no branch changed): 9 files conflict, 32 hunks: `pg_ledger.rs` 11, `pg_ledger_pg.rs` 10,
  `formal-invariants.yml` 3, `approval-ledger-scenario.json` 2, `render_approval_ledger_tlc.py` 2, `ApprovalLedger.tla` 1,
  `ApprovalLedger.cfg` 1, `deployment.yaml` 1, and a modify/delete on the generated `SOURCES.txt`. The conflicts are in the PostgreSQL ledger and
  the approval model, which are the invariants both PRs check.
- Recommendation: integrate after #553 is decided, in one branch, with one owner resolving the ledger conflicts. Re-run the formal and PostgreSQL
  suites on the merge result before any merge. This was not prepared as a branch, to avoid a second branch to maintain.

### Verification on the code head `49137636`

- Python (local, this machine): 1631 passed, 116 skipped, 0 failed, 2 errors (Docker on this machine; the same tests pass on the CI runner).
- Rust: `cargo test --locked` 517 passed, 0 failed, 40 ignored.
- CI on `251e11fa`: keyless signing success; multi-host success; concurrent isolation success (two runs); reproducibility failure (image digests);
  CLA Assistant skipped.


### Later in the twelfth pass: causes found from failing runs (head `0e132b89`)

Each failing stress run gave one cause; each cause is fixed in this pass, and the stress job then passed three of three times on `0e132b89`
(runs 46932351680, 46932354064, 46932356460).

- **Missing exit records (run 46918760278).** GitHub runs `run:` steps under `bash -e`; a failing pytest ended the invocation's subshell before it
  recorded its exit code. The gate correctly failed those invocations; the reason it gave was wrong. Fixed.
- **PostgreSQL port collision (run 46911543818).** The cluster took its ports by bind-then-release, so a second invocation could take one. Ports are
  now reserved by lock, as the etcd ranges are.
- **`pg_ctl start` waited on its own (run 46930104832).** Its default 60 s wait was the fixed wait the readiness helper was meant to replace. The
  launch now uses `-W`, and the bounded readiness check is the only wait.
- **Lease expired during revocation (run 46927535367).** A 3 s leader lease expired between the read and the revoke under load, and the revoke
  failed with `requested lease not found`. A revoke of a lease that is already gone is now success, in the Python authority and the Rust client.
- **etcd base range (hypothesis, run 46924331886).** The member port range overlapped the ephemeral ports; it now lies below them. This is a
  structural fix; the failure of that run had a base outside the ephemeral range, so the hypothesis is not confirmed.
- **Still open.** The earlier quorum failure of `r4-k1` in run 46886481260 has no captured member logs. Member logs and a timestamped event log of
  each start, kill and restart are now kept for any failed invocation.

### Final verification (head `aa29c1e2`)

- Stress job: three dispatched runs, 24 of 24 each (46937803137, 46937815988, 46937827882). Multi-host PostgreSQL: 234 passed (46941847697).
  Formal invariants: success (46941862779). Reproducibility: identical image digests `sha256:3fda42af8b2e…` on two runners (46941855243).
- Causes fixed in this pass, each from a failing run: missing exit records (`bash -e` ended the subshell); a PostgreSQL port collision;
  `pg_ctl start` waited its own 60 s; a leader lease expired during a revocation (now idempotent in Python and Rust); a lease expired during a
  fencing replay (the trace lease is 120 s; the traces model no expiry); the etcd port bases lay in the ephemeral range (now below it).
- Still open: T02 remains Incomplete. The earlier quorum failure of `r4-k1` (run 46886481260) has no captured member logs.

### Status

- Merge and release decision: **NO-GO**, unchanged. Blockers: the image reproducibility decision (R08), the T02 contention decision, R-9's remaining
  actions, the owner decisions in the adversarial review, the retired-token decision on `staging`, and PR #537's integration.

## Twelfth pass (2026-12-02): reproducibility, gate accounting, R-9 replays, residual reconciliation

Scope: the remediation request on PR #553. Nothing merged, published or deployed. PR #537 and issue #501 untouched. Local disk was
released by removing regenerable build output and disposable scratch from this session only (`rust/target/debug`, test directories).

### Branch state

- Local and remote were reconciled by fast-forward. The owner's five commits (`007537ce`, `b21770fd`, `20d5f46a`, `02ec0087`, `b13d7de0`) are
  preserved. No force-push. The owner's `b13d7de0` retried a Core start on a bind conflict; that retry was replaced by a race-free start (below).

### Container reproducibility (R08, R09) and container security scanning

- Forensics on two runners (run 46873386513) located the differences: layer 2 (the runtime package install) differed in four files that record
  the run's own time (apt and dpkg logs, the ldconfig cache). They are removed in the same layer now.
- BuildKit's timestamp rewrite did not cover every entry; the final `RUN` now normalizes entries newer than `SOURCE_DATE_EPOCH`, skipping the
  read-only runtime mounts.
- The runtime packages come from a Debian snapshot (`DEBIAN_SNAPSHOT=20261202`). The first snapshot (`20261101`) carried 38 HIGH findings that the
  container scan reported (run 46877084998, commit `11ba416c`); the scan is what caught the regression.
- Verified: run 46883826265 (commit `1eea1e23`) passed on two runners, and its rerun (attempt 2) on two more runners produced the same
  manifest `sha256:f8771d34…`; the Core binary `b05339a6…`, wheel `f3012729…` and sdist `2760eeea…` are identical in all four.
  On `7b7ec5f4`: run 46907071305, manifest `sha256:4f98ec9d…` identical on both runners; container scan run 46907071147 success.
- Not done: BuildKit pinned to a digest (recorded per run instead); the image is reproducible within a commit, not across commits.

### Concurrent isolation (T02, T04)

- The stress gate counts the launched invocations. Any missing exit record fails the job (the owner's wrapper gave such invocations the parent's
  wait status; that was replaced). The matrix must account for exactly 6W invocations (W = one per CPU, bounded by memory).
- Results on the final code: run 46907071235, 24 of 24. Earlier run 46886481260 (commit `3e535795`) reported 23 passed with 24 launched; one
  invocation (`r4-k1`) had two fencing tests fail with the authority unavailable under load, and no exit record. That run's etcd logs were not
  uploaded (the upload path was wrong). The cause is not determined. The job now uploads the member logs in one directory.
- Root cause of the "missing exit code" invocations (found in run 46911543818): GitHub runs `run:` steps under `bash -e`. The invocation's
  subshell ran pytest without a guard, so a failing pytest ended the subshell before it recorded its exit code. Those invocations had failed;
  the gate was right to fail them, but the reason it reported was wrong. Fixed: the subshell records pytest's code with `|| rc=$?`.
- A real collision was seen in the same run: a PostgreSQL primary could not bind its port (another process held it), because the cluster took
  its ports by bind-then-release. PostgreSQL ports are now reserved with file locks, as the etcd port ranges are.
- Verified on `efd5c8ca`: runs 46915069728 and 46915086847, 24 of 24 each, no missing exit records; multi-host run 46915086432, 234 passed.
- Still open: the etcd quorum failure of invocation `r4-k1` in run 46886481260 (commit `3e535795`) had no captured member logs, so its cause is
  undetermined. The job now uploads the member logs for any recurrence.
- PostgreSQL start readiness is measured: 432 starts per run; median 0.15 s; p95 0.42 s; max 0.64 s at load up to about 19 on 4 vCPUs.
- Core start: the Core binds port 0 and logs the port it bound; the harness reads it. The reserved-port race (`free_port()`) and the retry are gone.
  Verified locally with the release and fault-injection binaries: multi-host and adversarial HTTP suites, 26 passed.

### R-9 executable replay

- New real-system mappings (all in `python/tests/test_shared_traces_approval_dpv.py`): RotateKey and RevokeKey are signed registry events, read by
  the Rust Core at each signature (registry anchored in PostgreSQL); ActivatePolicy is a signed bundle the Core starts under; LoseAuthority fences
  the holder; TransferAuthority fences and starts the next Core under etcd.
- Model changes, each made to match the implementation: ActivatePolicy only while no holder runs; RetrySame only in the current epoch (the Core
  refuses a retry after a takeover, HTTP 409); the state projection records policy and key. TLC (v1.7.4, pinned hash) passes with the invariants
  (14,144 states; `docs/evidence/formal/2026-12-02/`).
- Seven faithful traces pass, with explicit probes (a policy change under a running holder is refused; a stale retry is refused; a takeover
  refuses the former holder). Negative controls: the same authorization without the key revocation is accepted and records the key; a takeover
  without fencing is refused by the implementation.
- Not represented by the model: the fencing precondition of TransferAuthority (represented by the replay's fence step); re-registration of a
  retired key. Not a refinement proof.

### Residual risks (R-6, R-7, R-9, R-10, R-2)

- R-6, R-7 and R-10 are implemented on the branch and tested (`oidc.rs`; `key_registry.rs` `check_trust_binding` with
  `test_trust_anchoring.py`; `fencing.rs` and `fencing_authority.py` with `test_fence_record_r10.py`). The reconciled table is in
  `docs/audit/adversarial-review-2026-12-01.md`, with the residual each one leaves.
- R-2 needs an owner decision; the alternatives, security implications and recommendation are in the same file.

### Legacy naming

- The branch has no occurrence of the retired name. Staging has nine (not modified). `docs/operations/namespace-migration.md` lists them with
  their compatibility consequences and the deprecation sequence.

### Verification on the code head `7b7ec5f4` (and the later head `efd5c8ca`, in the checklist)

- CI: all 20 workflow runs success; `CLA Assistant` skipped. Multi-host 229 passed; formal invariants success (run 46907071590).
- Local full Python regression (code before the final documentation commit): 1672 passed, 105 skipped, 0 failed, 3 errors. Two errors are Docker
  container pulls on this machine. One is a lost-quorum fixture teardown that failed once under 97% disk use and passed in three isolated runs.
- Rust `cargo test --locked --lib oidc`: 35 passed.

### Status

- Merge and release decision: **NO-GO**, unchanged. Blockers: T02's unexplained earlier failure (logs now collected); the owner decisions in
  the adversarial review (R-2 and the namespace deprecation date); the BuildKit digest pin; PR #537's integration (not started: 9 conflicting
  files, 32 hunks, in the PostgreSQL ledger and the approval model).

## Thirteenth pass (2026-12-02): R-10 gate, negative controls, R-7 confirmation, final-head CI

Scope: R-7 and R-10 (trust-file anchoring and mechanical fencing), the owner's R-9 and T02 commits merged without overwriting, and the
final-head verification. Nothing merged into staging, deployed, published, or closed; PR #537 and issue #501 untouched.

### What changed

- **R-10 for every primary, not only the last holder.** Each node has a fence record written only after its physical stop is confirmed.
  Promotion takes an exclusive lease-backed gate and is refused while any other current primary is not recorded as fenced. The lease fence
  completes only when the holder's node is recorded. Python (`fencing_authority.py`, `failover.py`) and Rust (`rust/src/fencing.rs`) follow
  the same protocol. Found and fixed by the replay: the Rust authority did not name the holder in its record, and the lease fence could
  complete without the node record.
- **Model.** `formal/FencedAuthority.tla` adds `RecordFence`, the gated `Promote`, and the invariant `RecordSound`. Two-node model (Ids
  {a,b,c}): 107,433 states, invariants hold. Three-node model (Ids {a}): 81,928 states, invariants hold, including concurrent promotions.
- **Negative controls.** M1 (epoch guard removed) violates `MonotoneApply`. M3 (promotion without the record) and M4 (record without a physical
  stop) violate `AtMostOneWritablePrimary`. The all-off negative configuration violates it too. M2 (takeover without a recorded lease fence)
  violates no invariant: promotion stays gated by the record, so two writers cannot arise, and the target still refuses stale epochs. M2 is
  therefore detected by its executable trace (`takeover_before_the_lease_fence_is_refused`): the replay checks the implementation against the
  faithful model at the step where M2 allows `Acquire(n2)` before `FenceEnd`. The implementation refuses it.
- **Traces.** Nine fencing scenarios, regenerated from the new graphs (`docs/evidence/formal/2026-12-02/`), with `FenceBegin`, `FenceEnd`
  and `RecordFence` as replayed actions. The replays run on a three-member etcd quorum, a PostgreSQL pair and real Core processes.
- **R-7 confirmed.** Trust anchoring 15, partner verification 6, registry on PostgreSQL 7, migration 0010 1: all pass.
- **Merge.** The owner's commits (`ed50b69` port-0 binding, `d76e63c` and `3ceccef` gate accounting, `efd5c8c` the root cause of the missing exit records (pytest under `bash -e`) and the PostgreSQL port locks, `7b7ec5f` R-9 replays, `86817fa` docs)
  are merged. The Core's port-0 binding replaces the retry written earlier here.

### Verification

| Check | Result |
|---|---|
| Rust `cargo test --locked` (this tree) | 525 passed, 0 failed, 40 ignored |
| Python `pytest tests` (this tree, local) | 1675 passed, 118 skipped, 0 failed, 0 errors (Docker-dependent tests skipped locally) |
| R-10 gate tests | 9 of 9 |
| Trace replay (fencing) | 15 of 15 |
| Failover scenarios | 5 of 5 |
| CI on code head `fc80a12` | every run success, `CLA Assistant` skipped by design (identifiers in the checklist) |
| Concurrent isolation (CI) | 24 of 24 invocations accounted (6W, W = 4), all passed |
| Reproducibility (CI) | compare step succeeded: Core binary, wheel, sdist and image ID identical across two runners |
| Multi-host PostgreSQL (CI) | 234 passed, including the container build and the independent-container test |

### Still open

- **The agent-reference concurrent-consumption HTTP 500** (CI run 46888478765 on `99b9fec`). It is not fixed. It did not reproduce in more
  than 1,100 local rounds of the scenario (8 threads each, some in four parallel processes) or in 25 demo runs. Its cause is not determined.
  The 5xx reason now carries the server's error code, so a recurrence will show it.
- **Model scope.** Bounded instances only; traces are sampled walks. This is not a refinement proof. The residual assumptions are A-FENCER,
  A-TOPOLOGY and A-GATE, stated in `docs/architecture/formal-correspondence.md`.
- **Environment.** Docker does not run on this host. The container-dependent tests run in the CI jobs.

## Fourteenth pass (2026-12-02): T02 root cause, release of expired leases, graceful teardown

Code head: `0c38660` (on top of `0735100`, which carries the T02 fixes above, and the owner's `aa29c1e`, a test-only TTL change for the replays; kept). The owner's documentation commit `4ab3511` is merged in without changes to its content.

- **Diagnosis (request and member level).** Every HTTP 404 and 503 failure in the graceful and baseline stress runs was raised at one
  step: `require()` two seconds after `kill m1`. The fixed sleep did not wait for the election after a member stop, so the read saw
  a quorum still re-forming. A lease with TTL 10 s could expire during that outage, and `release()` then raised
  `requested lease not found` although the lease was gone. `revoke_current()` already handled that case; `release()` did not.
- **Fix.** The one-member-down test waits up to 30 s for a linearizable read, then keeps its unchanged fence assertion; a quorum that
  never answers still fails the test. `release()` releases an already-expired lease and still raises on any other refusal, including
  no quorum (fail closed). Normal member teardown stops members with SIGTERM and a bounded wait; the deliberate SIGKILL crash
  scenarios are unchanged.
- **Tests.** `test_release_expired_lease.py`: expired lease released; no-quorum and other refusals raise. The R-10 gate tests and the
  fencing and failover files that call `release()` pass locally; the PostgreSQL-dependent tests skip without `AIGOV_TEST_PG_ADMIN_URL`
  and run in CI.
- **Stress (local, same tree, 24 invocations per round, two waves of 12, free space recorded before each round).**
  Round 1: 24 of 24 exit 0. Round 2: 24 of 24. Round 3: 24 of 24. No storage or bind errors in any member log.
  Before the fix (`f3e224f`, local): 11 of 36 invocations failed across three rounds.
- **WAL `no space left on device`.** Source not determined. Free space on the local volume was low during the earlier failing runs
  (the test suite itself refuses below 8 GB), and temporary directories from killed runs had accumulated (25 directories, about 12 GB,
  removed). None occurred in the 72 runs of this pass with 16 GB free. The suite already refuses to start below 8 GB free. Temporary directories left by a
  SIGKILLed run are not removed by the suite; that is a known gap. The root cause of the WAL error is not claimed.
- **Fourth cause, from CI.** Stress run 46944839656 (on `0735100`): invocation `r4-k9` failed with `could not bind IPv4 address
  "127.0.0.1": Address already in use` on port 46155, then `no postmaster.pid after 10.0s`. `reserve_port()` took the PostgreSQL port
  from `bind(0)`, i.e. from the ephemeral range, where another process's outgoing connection can hold the port. The fix draws the
  port from 10000 to 29999, as the etcd ports are drawn, keeps the lock and checks with a bind. Verified locally: the trace replay and
  PostgreSQL failover tests pass (20 of 20) with the local PostgreSQL 16 binaries.
- **Closed on CI.** The stress job on `c89f777` (the owner's bounded Docker probe, on top of `0c38660`): 18 consecutive runs, each
  24 of 24. T02's row rule (ten consecutive runs on the final head) is met. The documentation commit after `c89f777` changes no code.
- **Still open (not T02).** The earlier quorum failure of `r4-k1` (run 46886481260) has no captured member logs; the WAL
  `no space left on device` source is not determined. Previously open: CI on `0c38660` (dispatched manually for the relevant workflows, since no push-triggered runs registered for it).
  T02 closes only after ten consecutive stress runs on CI on this head. T15 stays incomplete until the exact-HEAD CI is green.

## Completion report (2026-12-02): PR #553 scope

**Status: PR #553 remediation complete within its defined scope (L01). External validation and enterprise release blockers stay open (G15, T09, T12, T13, T14, L06, L09; L02, L05, L10 not started).** CI on the final head `cbd55b6`: 21 runs, 20 success, `CLA Assistant` skipped by design.

Code head: `c89f7773`. Everything after it changes documentation only (verified with `git diff --name-only`, see the checklist's Exact HEAD).

### Results

- **Security scan (`security-scan`).** The earlier failure of run 46911451598 was Trivy failing to download its vulnerability database. The rerun
  (attempt 2) completed with success.
- **Python regression.** Full local run on `c89f7773`: 1690 passed, 107 skipped, 0 failed, 0 errors, exit 0, no cleanup reports. Every skip
  is an environment gate, and the reason is printed: Docker not available (the container tests run in CI, where Docker is available), the
  Core image not built, external hosts, or a Sigstore identity. The earlier local errors came from an unbounded `docker info` probe that
  blocked the run when Docker is installed but not running; the probe is now bounded (test-side change).
- **T02 (concurrent isolation).** Ten consecutive stress runs on `c89f7773` (46963194954 to 46963258504): each 24 of 24 accounted and passed.
  The row's closure rule (ten consecutive CI stress runs on the final code) is met. Three earlier runs on `aa29c1e2` (46937803137,
  46937815988, 46937827882) were also 24 of 24. The historical failure of invocation `r4-k1` in run 46886481260 (commit `3e535795`) is
  documented, not resolved: its member logs were not captured. It does not block the row, as instructed; the event log and member logs are
  kept for any new failure.
- **R-2 (executor).** Decided: the reference executor stays, with its limitations stated in the adversarial review. Production targets must
  enforce the fencing epoch atomically in the same write as the mutation. `fenced_target.execute` refuses a non-atomic target in strict mode
  (test `test_an_unsupported_target_is_refused_in_strict_mode`). No executor service was introduced.
- **Verification of the code head.** Multi-host PostgreSQL 234 passed (46960044240); python-aigov success (46960050385).

### Remaining (not internal work)

L01 and L06 remain Incomplete, for these items only: G15 (independent audit, not commissioned), T09 (Docker recovery, not authorized), T12 and
T13 (VM and multi-machine validation, not authorized), T14 (live staging provenance; Railway is not to be touched), L09 (production signing key,
an owner decision). Merge decision: **NO-GO**, unchanged. PR #537 and issue #501 are untouched and remain open.

## Related evidence included in this PR

This PR also carries two supporting engineering changes. Their detailed records are preserved outside the compliance-report directory so this PR has one canonical evidence report, as required by the compliance workflow:

- [Python CLI distribution and trusted-execution demo](../operations/cli-distribution-compatibility.md): canonical `aigov` entry point, migration behavior, synthetic demo scope, and test evidence. The breaking command migration is recorded in the Unreleased changelog; no package release is implied.
- [Hugging Face Space verifier correction](../integrations/hf-space-mcp-tool-name-fix-2026-12-01.md): correction to the read-only sample verification tool name and its deployment boundary.

These notes do not change the remaining release gates above or represent external audit evidence.
