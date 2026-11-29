# Multi-host Core: architecture, security, and status report

Branch `feat/multi-host-core`, from `origin/staging` at `dd1adb8` (PR #518 merged). `origin/staging` has since moved on by 174 commits; this branch
was created from `dd1adb8` as the request specifies, so it will need to be rebased or merged before it can land. Issue #501 stays open; this report adds
traceability rows and closes none of them.

## Status, in one paragraph

Multi-host operation is **not** delivered. What is delivered: a verified inventory of every host-local dependency; a design with five alternatives
evaluated and a chosen transactional model (transaction boundaries, lock order, linearization points, fencing, failure semantics, migration,
topologies, threat-model deltas); a database-authoritative ledger primitive with a single-use approval gate, idempotent retry, and chain
verification, tested against PostgreSQL with separate connection pools; and negative controls that reproduce, on the current single-host model, the
two limits that motivate the design. The HTTP service still uses the single-host filesystem ledger. The import tool, the distributed policy and key
state, the multi-container validation, and the performance comparison are not built. The single-host deployment remains the supported mode.

## Dependency inventory (verified at `dd1adb8`)

Host-local state, and the consequence for several hosts:

| Dependency | Consequence |
|---|---|
| Ledger file per tenant, its state and run-index sidecars | Two hosts with two copies fork the chain; only one host sees each approval |
| `flock` on `<ledger>.lock` and an in-process mutex per path | `flock` is not a cross-host lock; the mutex is per process |
| Policy filesystem record | A cache; the PostgreSQL row is the authority (already shared) |
| Key registry file and event log, re-read on each call | The PostgreSQL head anchor refuses a stale or forked copy; distributing the copies is an operator step |
| Signing seeds directory | Each host holds the seeds of the keys it may use |
| JWKS cache, principal and API-key maps, runtime key registrations | Per process; key changes need a restart on every host |
| Usage counters (default `memory`) | Per process; a `postgres` mode exists |
| Clock for issue time and expiry | Per host; the database clock is used in the design |

Full list with code references: `docs/architecture/multi-host-core.md`, section 1.

## Alternatives and the decision

| Option | Approval single use across hosts | Verdict |
|---|---|---|
| A. Keep file ledgers; copy files between hosts | No (negative control NC-2) | Rejected |
| B. Shared filesystem with `flock` | Only if the mount's lock holds; not a guarantee to rely on | Rejected |
| C. One active writer per tenant, failover by a database lease with fencing | Yes | Accepted as an intermediate mode (not built) |
| D. Database-authoritative ledger; every instance writes through transactions | Yes (unique key in the same transaction) | **Chosen.** Primitive built and tested; not wired |
| E. External consensus log | Yes | Rejected: a new service and key custody |

## Guarantees: what is implemented and tested

| Guarantee | Implementation | Test | Status |
|---|---|---|---|
| Atomic append and hash-chain consistency across hosts | `pg_ledger::append`: one transaction; the tenant head row is locked `FOR UPDATE` | `four_hosts_append_one_chain_without_loss` (100 appends, four pools) | Implemented, tested |
| Globally consistent order within a tenant | Sequence assigned under the head lock; `UNIQUE (tenant_id, seq)` | the same test; `verify_chain` | Implemented, tested |
| Tenant isolation | Every key is `(tenant_id, …)` | Composite keys; **no dedicated cross-tenant test yet** | Partly tested |
| Atomic single-use approval consumption | `approval_consumptions` unique key written in the same transaction as the event | `one_approval_authorizes_once_across_four_hosts` (1 authorized, 15 refused) | Implemented, tested |
| Duplicate event prevention | `UNIQUE (tenant_id, event_id)` and an explicit check | `duplicate_event_id_is_recorded_once_across_hosts` (1 recorded, 7 duplicates) | Implemented, tested |
| Consistent authorization issuance | Signed before commit, in the same transaction; stored in `issued_authorizations` | `one_approval_…`; `a_retry_after_a_lost_response_…` | Implemented, tested |
| Idempotent retry after a lost response | Duplicate returns the stored authorization; no second consumption | `a_retry_after_a_lost_response_returns_the_stored_authorization` | Implemented, tested |
| Transactional recovery after termination | Uncommitted work is rolled back by the database when the connection ends | `an_uncommitted_transaction_leaves_nothing_behind` (simulated by dropping the transaction) | Tested at the transaction boundary; **no real process kill** |
| Signing refusal leaves no record | Signing inside the transaction; a refusal rolls back | `a_signing_refusal_records_nothing_and_consumes_nothing` | Implemented, tested |
| Fail closed when the database is unavailable | Connection failure returns `Store` (refusal); nothing is written | `an_unreachable_database_refuses_without_partial_state` | Implemented, tested |
| Historical evidence verification | `verify_chain` over the database, same record format as the file ledger | used in the tests above | Implemented; **not exposed through the HTTP verification endpoints yet** |
| Existing evidence not silently migrated or discarded | Import design with per-tenant verification and a manifest | — | **Designed, not built** |

## Distributed policy and key management: not delivered

The design names the requirement: policy activation, key rotation, revocation, approval consumption, and issuance must linearize on the database.
The policy and registry anchor rows already exist in PostgreSQL. What is missing: reading both anchor rows `FOR SHARE` inside the consequential
transaction, and moving the registry event log into the database. Without them, the consequential transaction in `pg_ledger` does not yet check the
policy or the key state. The adversarial concurrency matrix in the request (activation during rotation, rollback during issuance, revocation during
issuance, concurrent updates, database restart during issuance, network interruption, stale instances) is **not run**. The file-model cross-process
tests from R-6 remain the only evidence for those combinations, and they run on one host.

## Negative controls (reproducible)

| Control | Result | Meaning |
|---|---|---|
| NC-1: approval on host A, call sent to host B (single-host model) | refused, `approval_not_found` | Fails closed; an availability limit |
| NC-2: ledger copied to host B before consumption (single-host model) | both hosts authorize the same approval | **Safety defect of file replication**; the reason for the database model |
| NC-3: check-then-act consumption across eight hosts (no unique key) | more than one host authorizes | The race the design rules out |

Evidence: `docs/evidence/multi-host/negative-controls.md`.

## Threat model deltas

Summarised in `docs/architecture/multi-host-core.md`, section 7. Principal points:

- A database administrator who can rewrite history can rewrite it. Append-only triggers and an off-host head hash detect edits that do not recompute the
  chain. This is residual R-2, now for the event store as well as the anchors.
- A stale or partitioned host refuses, because the consequential transaction needs the database.
- A replayed authorization is bound to the event id, the run, the tool, the argument digest, and the record hash.
- Clock skew affects issue time and expiry unless the database clock is used. The design uses it; the HTTP path does not yet.

## External side effects (separate from the database)

An executor can perform an external action and crash before its receipt is recorded. The database cannot make the action exactly-once. The
executor store prevents a second execution of one authorization, and reconciliation handles the in-doubt case (residual R-9, unchanged).

## Topologies

| Topology | Status |
|---|---|
| Single host, filesystem ledger | Supported (unchanged) |
| Several hosts, one database, one active writer per tenant (mode C) | Designed, not built |
| Several hosts, one database, several writers per tenant (mode D) | Primitive built and tested; not wired; not verified across machines |
| Several hosts sharing a filesystem ledger, or copying ledger files | **Unsupported**, demonstrated unsafe (NC-2) |

## Compatibility

The HTTP service's default path is unchanged. The migration `0005_pg_ledger.sql` is additive (four new tables, append-only triggers on the new event
table). The migration count is now 5 (`EXPECTED_SQLX_MIGRATION_COUNT`), and two operations documents are updated. Existing SDK, reference-agent,
evidence-export, and verification tests are run in the validation below; their results are the compatibility evidence.

## Not done, and what each needs

| Item | Needs |
|---|---|
| HTTP service on the database ledger (writes, verification, exports, bundles) | Wiring `post_evidence`, the verify and export paths, and the bundle code to `pg_ledger`; a per-tenant mode switch |
| Import of filesystem evidence | The import tool in `docs/architecture/multi-host-core.md` section 5 |
| Policy and registry reads inside the consequential transaction | `FOR SHARE` reads of both anchors; registry events in the database |
| Adversarial concurrency matrix (policy, keys, restarts, partitions, process kills at boundaries) | Test harness for multiple Core processes against the database mode |
| Multi-host validation (2, 4, 8 containers with separate filesystems and network identities) | A compose setup on the database mode; not started |
| Performance comparison with the single-host implementation | The wired mode; then the benchmark |
| Real process termination at transaction boundaries | A test process that is killed mid-transaction |
| Cross-tenant isolation test | A dedicated test |
| Backup, restore, observability, and capacity procedures for the multi-host mode | Written after the wired mode exists |

## Issue #501 traceability (added rows; #501 stays open)

| Row | Requirement | Evidence | Status |
|---|---|---|---|
| M-1 | Shared authority for approval consumption across hosts | `pg_ledger` gate; `one_approval_authorizes_once_across_four_hosts` | PASS for the primitive (not wired) |
| M-2 | Shared authority for the chain across hosts | `four_hosts_append_one_chain_without_loss` | PASS for the primitive (not wired) |
| M-3 | Single-host file replication is unsafe | NC-2 | FAIL demonstrated (documented as unsupported) |
| M-4 | Fail closed on database unavailability | `an_unreachable_database_refuses_without_partial_state` | PASS for the primitive |
| M-5 | Policy and key state consistent across hosts | — | NOT VERIFIED (not built) |
| M-6 | Migration of existing evidence without loss | — | NOT VERIFIED (designed) |
| M-7 | Multi-host validation on separate hosts | — | NOT VERIFIED (not run) |
| M-8 | Performance against single host | — | NOT VERIFIED (not built) |

## Evaluation gate

Passes when: the design documents the transaction boundaries, lock order, linearization, fencing, failure semantics, and migration; the primitive's
guarantees are tested against PostgreSQL with separate connection pools; each confirmed defect of the file model has a reproducible negative control; the
default path is unchanged and the full validation passes. Status: the design, the primitive, and the controls are complete. The default path's validation
is recorded in this report's validation section. The items marked "Not done" are not claimed.

## Human approval gate

Not approved. The owner must decide before any multi-host use: whether the database mode is built (the phases in "Not done"), which tenants move first,
whether mode C (one writer per tenant with failover) is acceptable as the first multi-host step, and whether the import procedure is acceptable for
existing filesystem evidence. Issue #501 is not closed by this report.
