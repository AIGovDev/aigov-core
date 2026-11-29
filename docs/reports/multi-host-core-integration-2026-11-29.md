# Multi-host Core: database-backed HTTP integration, status

Branch `feat/multi-host-core-integration` (from `origin/staging`, merged with staging at `8e6d6bb`). Final tested commit: `4f43359`.
Issue #501 stays open. **No PR is open.** Several acceptance criteria are not met (listed under "Not done"), and a PR claiming them
would be wrong. Production migration and deployment are not approved.

## Status

Core runs on the PostgreSQL ledger (`AIGOV_LEDGER_BACKEND=postgres`). Authorization time comes from the database clock, retries are
idempotent with explicit refusals, the read endpoints (status, bundle, bundle hash, compliance, export, verify) read the database, a
filesystem-to-database migration tool exists, and the transaction-boundary and network failure cases are tested over HTTP. Three
Core containers with separate volumes and network addresses share only one PostgreSQL container, and the authorization is issued once
across them. Benchmarks were run and show that, on this host, adding instances does not raise write throughput.

## Test evidence at the final commit (`4f43359`)

| Suite | Result |
|---|---|
| `cargo test --locked` (full Rust suite) | 404 passed, 0 failed |
| Database-mode Python: HTTP semantics, failure matrix, migration, restore, file-mode negative controls | 28 passed |
| Multi-container (3 Core containers, final image `aigov-core:mh-4f43359`) | 2 passed |
| Restore (`pg_dump` / `pg_restore` in an isolated container) | 1 passed |

All database tests ran against PostgreSQL on a container this session created (see "Incident" below). The destructive tests create
their own containers and remove them.

## Acceptance items

**Database-backed reads (P0).** Authorization status, bundle, bundle hash, compliance summary, evidence export, and verify read the
database. The `501 LEDGER_BACKEND_UNSUPPORTED` responses are removed. Compatibility is tested against the file mode: the export has
the same shape and decision (`test_file_and_database_modes_agree_on_authorization_and_read_endpoints`). Two intentional differences:
the bundle and export record the ledger identity `postgres://ledger_events/tenant/<id>` instead of a host path, and hashes that cover
a call's random authorization id and issue time differ between runs. Pagination: the HTTP service has no paginated endpoints, so there
was nothing to preserve.

**Database-authoritative time (P0).** The issue time is `clock_timestamp()`, read after the tenant's head lock. Expiry is that time plus
the TTL. The event payload records the same expiry, stamped inside the transaction. Status checks compare with the database clock. Tested
with hosts one day ahead and one day behind: issue times are within seconds of the database time, validity equals the TTL, and
expiry is judged by the database on every host (`test_clock_skew_*`, `test_expiry_is_judged_by_the_database_clock_*`). The skew
knob exists only in the fault-injection build.

**Idempotency (P0).** A retry is answered from the stored record only when tenant, request digest, and principal all match. Then the
authorization is returned only while it is unexpired and its approval is not revoked. Otherwise: a conflict with nothing disclosed
(`test_a_retry_with_a_different_request_principal_or_tenant_discloses_nothing`), `AUTHORIZATION_EXPIRED`, or `APPROVAL_REVOKED`. Event
ids are unique across tenants in database mode. Documented difference: an identical retry gets `200` with `duplicate: true` in database
mode, where the file mode returns `409`.

**Migration (P0).** `migrate_ledger_to_postgres`: a strict read-only verification of the source, a dry run, and a single-transaction
import that compares its rows with the source before commit. Tested: tampered source, torn last record, double-consumed approval in the
source, conflicting database, interrupted import (nothing left behind, rerun succeeds), duplicate import (no-op), and rollback (the
filesystem ledger is unchanged and serves). Runbook: `docs/operations/multi-host-migration.md`. No customer data was used.

**Concurrency matrix (P0), HTTP level, what was run:**
- Concurrent consumption of one approval across three hosts: exactly one authorization.
- SIGKILL of one host during 18 concurrent calls: at most one authorization, database and clients agree, chain verifies.
- Termination inside the transaction (fault-injection points): before the lock is released and before commit, nothing is recorded and
  the approval stays usable; after commit but before the response, the retry on another host returns the stored authorization.
- Network cut between one Core and PostgreSQL (TCP forwarder): calls during the cut are refused and record nothing, `/ready` is 503;
  after reconnection the same call succeeds and `/ready` is 200.
- PostgreSQL restarted during 16 concurrent calls (isolated container): no double consumption, every "authorized" response is in the
  database, chain verifies.
- Cross-tenant: another tenant's key cannot read this tenant's evidence, cannot consume its approvals, and receives no authorization.
- Stale instances: covered at the database level (pins refuse a superseded policy revision, a host behind the anchor, a stale registry
  copy); not run over HTTP.

**Multi-container validation (P0).** Three Core containers (separate volumes, separate addresses, one shared PostgreSQL container).
Verified: the authorization is issued once across containers; the read endpoints agree; `/verify` is ok on each; a wrong key gets 401
on each; no container writes a file ledger; a killed container is survived by the others and rejoins with the same state. The containers
run `AIGOV_ENVIRONMENT=dev` because this test topology has no signing keys or policy bundles; the image's default (prod) was not used.

**Benchmark (P1).** `scripts/multihost_benchmark.py`, 10 s per configuration, 32 client threads in 4 processes, on a 12-CPU host.
Raw results: `docs/evidence/multi-host/bench-*-2026-11-29.json`. Table in `docs/operations/multi-host-database-mode.md`.

| Configuration | Result |
|---|---|
| Filesystem, one Core | 46.6 accepted req/s, p95 786 ms |
| PostgreSQL, one tenant, 1 / 2 / 4 / 8 instances | 172 / 115 / 150 / 174 req/s, p95 375 / 916 / 733 / 485 ms |
| PostgreSQL, eight tenants, 1 / 2 / 4 / 8 instances | 534 / 432 / 577 / 292 req/s, p95 133 / 191 / 167 / 431 ms |
| PostgreSQL, eight tenants, 4 instances, one killed mid-run | 576 req/s; 13.6% refused (requests to the killed host); recovery 0.003 s to the next success |

What the numbers say: the Core processes used 1 to 5 CPU-seconds in each 10-second run, so the Cores are not the limit. The limit is
the database commit path: a commit inside the Docker VM on macOS, with fsync. Within one tenant every write also waits for the tenant's
head lock. Adding instances therefore does not add write throughput on this host. Measured variance between runs is large (for
example, the single-tenant 2-instance run is slower than 1 instance); these are single runs, not averages. The filesystem baseline is
slow because each append re-reads the ledger file. That is a property of the file mode, not a database measurement.

**Operations (P1).** `docs/operations/multi-host-database-mode.md` (topology, configuration, time, idempotency, reads, failure
behaviour, observability, backup and restore, rollback, capacity) and `docs/operations/multi-host-migration.md`.

## Intentional differences from the filesystem mode

- Duplicate event ids: `200` with the stored authorization for an identical, unexpired, unrevoked retry; `409` otherwise. File mode: `409`.
- Authorization time: database clock. File mode: host clock.
- Ledger identity in bundles and exports: `postgres://ledger_events/tenant/<id>`. File mode: the ledger path.
- Readiness in database mode: derived from the database, not from a directory.
- Event ids are unique across tenants in database mode.

## Not done

| Item | Why it is open |
|---|---|
| Policy activation, key rotation, and key revocation during issuance, over HTTP (including the simultaneous case) | Needs signed policy bundles (staging/production mode) and a signed key registry with anchor compare-and-swap. The database-level pins are tested; the end-to-end scenario is not. |
| Stale Core over HTTP | Same prerequisite as above. |
| Full Python suite, security harness, crash-consistency gate, customer pilot, SDK downstream checks, enterprise readiness checks | Not run in this session. Only the database-mode and file-mode negative-control modules were run. |
| CI on the PR | No PR is open. |
| Multi-machine validation, managed PostgreSQL, replicas, failover | Not built. The tests are on one host with containers. |
| Filesystem-ledger rollback after database writes | An export from the database into a file ledger is not built. The runbook says to restore from backup instead. |

## Incident: shared PostgreSQL

The early test runs in this session used `127.0.0.1:5432` as the PostgreSQL admin URL. That port belongs to
`aigov-staging-local-postgres-1`, a container this session did not create. The test fixtures created and dropped their own randomly named
databases there, and the benchmark placed load on it. I stopped using it once I noticed. The benchmark that is reported was rerun on a
container this session created (`aigov-session-pg-54609`, removed at the end of work).

The shared instance holds 351 `aigov*` databases. Most are `aigov_anchor_*`, created by the Rust test harness (`common::fresh_database_url`),
which does not drop them. I did not delete any. A request to drop this session's own benchmark database (`aigov_bench_test_*`) was denied by the
permission system, and I did not retry it. Decision needed from the owner: whether to clean up the shared instance, and whether the test
harness should drop its databases.

## Human approval gate

Not approved. The owner must decide before any PR, deployment, or multi-host use: whether to open a PR with the scope above, whether the
policy/rotation scenarios are required before a pilot, whether the filesystem-rollback export is required, and the cleanup of the shared PostgreSQL
instance.
