# Multi-host Core: HTTP integration, status

Branch `feat/multi-host-core-integration`, created from `origin/staging` at `92f847b`. The base `dd1adb8` was not reused.
Issue #501 stays open. No PR is open yet: the acceptance criteria in the request are not all met (see "Not done"), and a PR
that claimed them would be wrong. The owner decides whether to open a PR with the partial scope.

## Status, in one paragraph

The HTTP service can now run on the PostgreSQL ledger, selected by `AIGOV_LEDGER_BACKEND=postgres` (default `filesystem`). In that
mode, independent Core processes, each with its own ledger directory and no shared filesystem, share one database, and a single
approval is consumed once across them. The policy and registry pins are checked in the consequential transaction, and the
policy check runs on the run's events read under the tenant lock. Five read endpoints and the verification endpoint still need
the file ledger, so they refuse with `501 LEDGER_BACKEND_UNSUPPORTED` in database mode. The migration tool, the adversarial
concurrency matrix (beyond the cases listed below), the multi-container validation, the benchmarks, and the operations
documents are not built. The file-ledger default path is unchanged, and its negative controls and the full Rust suite pass.

## Commits on the branch

| Commit | What |
|---|---|
| `6b76154` | Pins to the policy and registry anchors inside the transaction (`FOR SHARE`), the policy check under the lock, the run reader (migration 0006) |
| `28ecb47` | HTTP ingest on the database ledger; `AIGOV_LEDGER_BACKEND`; fail-open fix (snapshot view) |
| `755a0d6` | HTTP tests: three independent Core processes, one database |
| `c961a0e` | PostgreSQL tests: pin refusals, stale registry, tenant isolation of approvals |
| `d816a88` | Kill test: a host killed with SIGKILL mid-consumption |
| `c0f8c32` | Integration test moved to the snapshot view |

## Configuration

- `AIGOV_LEDGER_BACKEND`: `filesystem` (default) or `postgres`. Any other value refuses to start.
- `postgres` requires `AIGOV_DATABASE_URL` (or `DATABASE_URL`). Without it the process refuses to start.
- Migrations are an explicit step: `AIGOV_AUTO_MIGRATE=1` on one host before the others start. Two hosts migrating at the same
  time is not supported.

## Guarantees: implemented and tested

| Guarantee | Implementation | Test | Status |
|---|---|---|---|
| Approval consumed once across hosts (HTTP) | `pg_ledger::append`, unique key in `approval_consumptions` | `test_an_approval_recorded_on_one_host_authorizes_once_across_hosts` | Tested over HTTP, three processes |
| Concurrent consumption across hosts | Tenant head row `FOR UPDATE`; consumption in the same transaction | `test_concurrent_consumption_across_hosts_authorizes_exactly_one` (12 calls, 3 hosts) | Tested over HTTP |
| Host killed mid-consumption | Database rolls back uncommitted work | `test_a_host_killed_mid_consumption_cannot_leave_a_second_authorization` (SIGKILL, 18 calls) | Tested; passed 3 runs |
| No filesystem ledger in database mode | Ledger writes go only to the database | the same tests assert no `audit_log__*.jsonl` | Tested |
| Chain verifiable from the database alone | Record hash `sha256(prev || "\n" || event_json)` recomputed by the test | `_chain_from_database` in each HTTP test | Tested |
| Superseded policy revision refused | `policy_revision_anchor` `FOR SHARE` in the transaction | `a_superseded_policy_revision_is_refused_and_records_nothing` | Tested (SQL level) |
| Digest differs at anchored revision refused | same | `a_policy_digest_that_differs_at_the_anchored_revision_is_refused` | Tested (SQL level) |
| Host behind the anchor refused | same | `a_host_that_serves_a_revision_ahead_of_the_anchor_is_unavailable_not_authorized` | Tested (SQL level) |
| Missing anchor row refused | same | `a_policy_with_no_anchor_row_is_unavailable` | Tested (SQL level) |
| Stale registry copy refused | `key_registry_anchor` `FOR SHARE`; head compared with the verified view | `a_stale_registry_copy_is_refused_and_the_current_one_is_accepted` | Tested (SQL level) |
| Policy rejection under the lock records nothing | check runs before the insert | `a_policy_rejection_under_the_lock_records_nothing` | Tested |
| Tenant cannot consume another tenant's approval | every key includes `tenant_id` | `a_tenant_cannot_consume_another_tenants_approval` | Tested (SQL level) |
| Signing refusal records nothing | signing inside the transaction, before commit | `a_signing_refusal_records_nothing_and_consumes_nothing` | Tested |
| Retry after a lost response | duplicate returns the stored authorization | `a_retry_after_a_lost_response_returns_the_stored_authorization` | Tested (SQL level) |
| Unreachable database refuses | connection error returns refusal | `an_unreachable_database_refuses_without_partial_state` | Tested |
| Fail-open history read removed | snapshot view built only from a successful read | `an_unreadable_ledger_is_an_error_not_an_empty_history` (negative control) | Tested |
| Startup refusals | backend name and missing URL | `test_a_database_backed_host_refuses_to_start_without_a_database_url`, `test_an_unknown_ledger_backend_refuses_to_start` | Tested |
| Single-host mode unchanged | default backend | file negative controls NC-1 (refused) and NC-2 (authorizes twice, the documented defect) | Tested |

Full suite: `cargo test --locked` with `AIGOV_TEST_PG_ADMIN_URL` set: 404 passed, 0 failed. Database-mode HTTP tests: 5 passed,
and the kill test passed on three consecutive runs.

## Deviations from the design, stated

- **Authorization times come from the host clock**, not from `transaction_timestamp()` as the design says. The execution-event
  payload carries the same times, which are fixed before the transaction, so the payload and the authorization agree. Clock skew
  between hosts therefore still affects issue time and expiry. This is residual M-clock and is not closed.
- **A duplicate event id returns `200` with `duplicate: true` and the stored authorization** in database mode. The file mode
  returns `409 DUPLICATE_EVENT_ID`. Clients of database mode must accept the `200`.
- **Approval consumption in database mode applies to every consequential call that names an approval**, including calls without
  a principal. The file mode applied the locked check only with a principal. This is stricter.
- **Policy pins use the in-force revisions this process serves.** The anchor check refuses a superseded one. A process that
  serves no revision has no policy pin, so it relies on the registry pin and the policy check alone for that case.

## Not done, and what each needs

| Item | Status |
|---|---|
| Read endpoints in database mode: authorization status, bundle, bundle hash, compliance, export, verify | Refuse with `501 LEDGER_BACKEND_UNSUPPORTED`. Needs a database-backed run reader for each, and `verify_chain` exposed through the verify endpoint. |
| Import of existing filesystem ledgers (design section 5) | Not built. Needs the read-only import tool with per-tenant chain verification, a manifest, idempotence, and the cutover procedure. |
| Adversarial concurrency matrix over HTTP: policy activation, rotation, revocation during issuance | Covered at SQL level for pins; not run over HTTP with real activation or rotation. |
| Database restart during issuance; network interruption between host and database | Not run. Restarting the local PostgreSQL would affect other sessions' work, so it was not done here. |
| Multi-container validation (2, 4, 8 containers, separate volumes and network identities) | Not built. Needs a compose setup. |
| Benchmarks at 1, 2, 4, 8 instances, against single-host | Not built. |
| Cross-tenant HTTP test | The SQL-level test exists; an HTTP-level test with a second tenant key is not yet written. |
| Backup, restore, migration, rollback, operations documentation for database mode | Not written. |
| Issue #501 traceability | Not updated on GitHub. Update when a PR exists, so the rows match what is in it. |
| PR against latest `origin/staging` | Not opened. Opening it now would claim criteria that are not met. |

## Human approval gate

Not approved. Before any multi-host use the owner must decide: whether database mode is enabled for any tenant; whether the
import procedure is acceptable for existing filesystem evidence; whether the read endpoints must be served before a pilot; and
whether the host-clock deviation above is acceptable or the database clock must be used.
