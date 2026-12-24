# Core in database mode: deployment, operation, recovery, and capacity

Status: implemented and tested locally (see `docs/reports/multi-host-core-integration-2026-11-29.md`). The single-host filesystem
mode is still the default and the supported production mode. **Deployment, production migration, and any multi-host use in a real
environment are not approved.** This document describes the procedure; the owner decides when it runs.

## Supported topology

| Topology | Status |
|---|---|
| One Core, filesystem ledger (default) | Supported (unchanged) |
| Several Core instances, one PostgreSQL database, database ledger (`AIGOV_LEDGER_BACKEND=postgres`) | Supported for the tested configurations below |
| Several Core instances with ledger files on a shared filesystem, or with copied ledger files | **Not supported.** Demonstrated unsafe (negative control NC-2). |
| Filesystem and database mode for the same tenant at once | **Not supported.** A tenant has one authoritative store; cutover is the migration runbook. |

Tested configurations: 1 to 8 instances on separate ledger directories (processes on one host, and 3 separate containers with
separate volumes and network addresses sharing one PostgreSQL container). Not tested: instances on separate machines, a managed
PostgreSQL service, PostgreSQL replicas or failover, and a PostgreSQL version other than 16.

## Configuration

| Variable | Meaning |
|---|---|
| `AIGOV_LEDGER_BACKEND` | `filesystem` (default) or `postgres`. Any other value refuses to start. |
| `AIGOV_DATABASE_URL` (or `DATABASE_URL`) | Required with `postgres`. The process refuses to start without it. Not written to logs or manifests by this code. |
| `AIGOV_AUTO_MIGRATE` | `1` runs the schema migrations at startup. Set it on **one** instance, and let it finish before the others start. Migrations are an operator step; two instances migrating at once are not supported. |
| `AIGOV_EXECUTION_AUTH_TTL_SECONDS` | Validity of an issued authorization. The expiry is computed from the database clock. |

The other variables (principals, API keys, signing seed or registry, policy bundle) are unchanged from the filesystem mode.

## Time

Authorization issue times and expiries come from the **database clock** (`clock_timestamp()`), read after the tenant's head lock is
held. A host's clock does not affect them. Tested with hosts one day ahead and one day behind: the issue times are within seconds
of the database time, the validity equals the configured TTL, and an authorization expires on the database clock on every host.
The file mode keeps its previous host-clock behaviour (documented compatibility difference).

## Idempotent retries

An identical request from the same tenant and principal returns the original record hash with `duplicate: true`, never an
execution authorization. Both backends follow this contract. The acknowledgement is evidence that the event was committed,
not permission to execute it; expiry and revocation are evaluated separately by the executor status endpoint.

| Retry | Response |
|---|---|
| Same request, same principal (including after expiry or revocation) | `200`, `duplicate: true`, original record hash, no authorization |
| Different payload or principal within a tenant | `409 DUPLICATE_EVENT_ID`, no authorization or record hash |
| Legacy event without a request digest | `409 DUPLICATE_EVENT_ID`, no authorization or record hash |

The same event ID in another tenant is a separate namespace and cannot retrieve this tenant's record or authorization.
PostgreSQL durability and policy/key pin checks still apply; a failed check may refuse the acknowledgement.
A client that lost its initial authorization response must not execute a call using the duplicate acknowledgement alone.

## Reads

Authorization status, bundle, bundle hash, compliance summary, evidence export, and verification all read the database in
database mode. The bundle and export record the ledger identity `postgres://ledger_events/tenant/<id>` where the file mode records
a host path, because a host path differs between instances. Hashes that cover the random authorization id and issue time of a
call differ between independent runs by design.

## Failure behaviour

| Failure | Result |
|---|---|
| Database unreachable during a call | `5xx`, nothing recorded, nothing consumed. Tested by cutting the connection. |
| Database unreachable | `/ready` returns `503` (its database checks are the database's). Returns `200` after reconnection. |
| Core terminated before commit | nothing recorded; the approval remains usable on another instance |
| Core terminated after commit, before the response | the retry on another instance acknowledges the committed record without returning authorization |
| PostgreSQL restarted during issuance | no approval consumed twice; every "authorized" response is found in the database; the chain verifies |
| Another tenant's key | cannot read this tenant's evidence, cannot consume its approvals |
| Core instance killed | the other instances continue; the killed instance rejoins with the same state |

Not tested: policy activation, key rotation, and key revocation over HTTP during issuance (the database-level pins are tested; the
end-to-end HTTP scenario needs signed bundles and a signed key registry).

## Observability

- `GET /health` (liveness), `GET /ready` (database reachable, schema in place, tenant tables readable in database mode), `GET /metrics`.
- Ingest outcomes are logged as `evidence_ingest` lines with the HTTP status and the ledger scope.
- A refusal always carries a stable error code (`APPROVAL_REVOKED`, `AUTHORIZATION_EXPIRED`, `LEDGER_UNAVAILABLE`, `REGISTRY_STALE`,
  `POLICY_REVISION_SUPERSEDED`, `POLICY_ANCHOR_UNAVAILABLE`,).
- Alert on: `/ready` not `200` for more than a minute; any `REGISTRY_STALE` or `POLICY_REVISION_SUPERSEDED` (a host serves an old
  revision or key state); any `DUPLICATE_EVENT_ID` spike (client retry storms).

## Backup and restore

The database is the authoritative ledger in this mode. Back it up with the PostgreSQL logical tools, on a schedule the owner sets:

    pg_dump --format=custom --file=aigov-<date>.dump "$AIGOV_DATABASE_URL"

Restore into a new, empty database, then run the Core against it and check the chain:

    createdb aigov_restore
    pg_restore --dbname=aigov_restore aigov-<date>.dump
    # start a Core with AIGOV_LEDGER_BACKEND=postgres and AIGOV_DATABASE_URL=.../aigov_restore, then:
    curl -H "Authorization: Bearer $KEY" http://127.0.0.1:8088/verify   # expect "ok": true

Restoration is tested in `python/tests/test_pg_restore.py` (dump, restore into a new database, recompute the chain from the restored
rows, and compare the record count and head with the original). Keep the filesystem ledger archives for tenants that were never
migrated. Store the dumps and the manifests of migrated tenants in the offsite backup location the owner has approved.

## Rollback

- Filesystem to database: see `multi-host-migration.md`. Before database-mode writes, rollback is a configuration change.
- After database-mode writes: restore from a backup taken before the migration. An export from the database into a filesystem
  ledger is not built.

## Capacity planning

Measured with `scripts/multihost_benchmark.py` on this host (12 CPUs, 24 GB) with 32 client threads on the same host, each request an
`ai_discovery_reported` event. The clients and every Core share the CPUs, so these are relative numbers for this host and this
generator, not a production forecast. The raw results are in `docs/evidence/multi-host/bench-*-2026-11-29.json`.

| Mode | Instances | Tenants | Accepted req/s | p50 ms | p95 ms | p99 ms | Refusal rate | Core CPU s (10 s) | Client CPU s | Recovery s |
|---|---|---|---|---|---|---|---|---|---|---|
| filesystem (baseline) | 1 | 1 | 46.6 | 734.89 | 785.81 | 795.85 | 0.0 | 1.1 | 0.43 | - |
| postgres | 1 | 1 | 171.5 | 156.01 | 375.1 | 644.45 | 0.0 | 1.5 | 0.81 | - |
| postgres | 2 | 1 | 114.6 | 232.55 | 915.66 | 1282.29 | 0.0 | 1.3 | 0.68 | - |
| postgres | 4 | 1 | 149.9 | 138.32 | 733.16 | 1176.8 | 0.0 | 1.6 | 0.67 | - |
| postgres | 8 | 1 | 174.1 | 137.26 | 484.5 | 783.14 | 0.0 | 2.1 | 0.7 | - |
| postgres | 1 | 8 | 533.5 | 47.23 | 133.21 | 237.13 | 0.0 | 3.6 | 1.47 | - |
| postgres | 2 | 8 | 432.3 | 56.35 | 191.49 | 369.16 | 0.0 | 3.4 | 1.39 | - |
| postgres | 4 | 8 | 576.8 | 34.24 | 167.24 | 285.22 | 0.0 | 5.0 | 1.64 | - |
| postgres | 8 | 8 | 292.1 | 33.09 | 431.13 | 1235.61 | 0.0 | 3.5 | 1.16 | - |
| postgres, one killed | 4 | 8 | 575.8 | 37.83 | 156.67 | 263.06 | 0.1358 | 5.4 | 2.08 | 0.003 |

What the numbers say, in terms that matter for sizing:
- Within one tenant, every write waits for the tenant's head lock. Adding instances does not add write throughput for that tenant.
- Across tenants, writes proceed in parallel, bounded by the database. Measure your own tenant mix before sizing.
- The database is the shared resource. Its connection pool (10 per instance) and its disk and fsync rate set the ceiling.
- The filesystem baseline is slow at this workload because each append re-reads the whole ledger file. That is a property of the
  file mode and a reason to move busy tenants to database mode, but it is not a fair comparison of database hardware.
