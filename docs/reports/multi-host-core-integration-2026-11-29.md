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
- A prior focused CI run on the earlier code head completed 77 tests successfully and reported 2 failures in the one-node container tests, because those test containers had not opted into `single_node`. The tests now set that mode explicitly. The workflow is rerunning on the current PR head; no result is claimed until that run completes.
- Two strict expected failures remain intentionally visible: a promoted standby needs operator reconfiguration for writes, and a stale primary can authorize after an operator removes its synchronous requirement. The latter is a critical split-brain/fencing gap. No external fencing authority, automatic failover procedure, multi-machine test, or production approval exists.
- Internal CI and local testing are not an independent security audit. Hash-chain consistency is not proof of factual truth, signer identity, action occurrence, or regulatory compliance.

## Evaluation gate

Keep multi-host production use disabled until the exact-head PostgreSQL workflow passes, the stale-primary fencing risk is resolved or explicitly contained by an externally verified operator fence, and deployment-specific staging validation is completed. The current workflow tests isolated local primary/standby processes and separate Core processes/containers; it does not establish multi-machine availability or production readiness.

## Human approval gate

No production deployment, live staging exercise, shared database cleanup, Docker Desktop restart, VM provisioning, paid service, or financial commitment is authorized. The owner decisions in the remediation notes remain pending. No independent external audit has been completed.

---

# Distributed production verification (restored into this report, 2026-11-29)

The separate verification report was consolidated away by a later commit, which removed its content. Its content is restored here unchanged, so that this report is the single report for PR #553.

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

