# Multi-host Core: architecture, transaction model, and threat model

Status: **design plus a PostgreSQL append primitive with policy and key-registry anchor checks.** The primitive and PostgreSQL integration tests
are in `rust/src/pg_ledger.rs` and `rust/tests/pg_ledger_pg.rs`; it is not wired into HTTP authorization. The single-host filesystem mode remains the
supported deployment until the phases below are complete and verified.

## 1. Dependency inventory (verified in the code at `dd1adb8`)

Every place where a Core instance holds state that other instances cannot see.

| Dependency | Where | Host-local? | Consequence for multiple hosts |
|---|---|---|---|
| Ledger file (JSONL, hash chain, per tenant) | `rust/src/audit_store.rs` (`audit_log__<tenant>.jsonl`) | yes | Two hosts appending to two copies fork the chain; only one host sees each approval |
| Ledger sidecars: state file, per-run index files | `audit_store.rs` (`.state.json`, `.run.<id>.events`) | yes | Index and state describe one copy; a second copy's index is stale |
| Append serialisation: `flock` on `<ledger>.lock` plus an in-process mutex per path | `audit_store.rs` (`LedgerFileLock`, `LEDGER_LOCKS`) | yes | `flock` is not a cross-host lock (NFS semantics vary); the in-process mutex is per process |
| Policy filesystem record (`policy_watermark.json`, `.lock`) | `rust/src/policy_watermark.rs` | yes | Cache only; the PostgreSQL row `policy_revision_anchor` is the authority (already shared) |
| Key registry file and event log | `rust/src/key_registry.rs` (`load_verified`, read per call) | yes (the file) | The PostgreSQL head anchor (`key_registry_anchor`) detects a stale or forked copy and refuses; the copies still have to be distributed |
| Signing seeds directory | `rust/src/execution_authorization.rs` | yes | Each host holds the seed of each active key; key distribution is an operator step |
| JWKS cache | `rust/src/auth.rs`, `rust/src/oidc.rs` | per process | Each process fetches keys; an unknown `kid` triggers a refresh; a rotated key is seen within the cache window |
| API-key and principal maps | `audit_api_key.rs`, `principals.rs` (`OnceCell`) | per process, set at start | Changing a key needs a restart on every host (no shared revocation list) |
| Usage and metering counters | `api_usage.rs` (default `memory`) | per process | Quotas are per process; a `postgres` mode exists |
| Runtime API-key registrations | `audit_api_key.rs` (`RUNTIME_API_KEY_TENANT_MAP`) | per process | Registrations do not propagate |
| Clock for issuance and expiry | `execution_authorization.rs` (`Utc::now()`) | per host | Hosts with skewed clocks issue different expiries; executors apply their own skew allowance |
| Request limits and in-flight counter | `request_limits.rs` | per process | Limits are per host by design |

Not host-local: the PostgreSQL policy anchor (`policy_revision_anchor`), the registry head anchor (`key_registry_anchor`), the executor store, and
the DB-issued API keys (`aigov_issued_api_keys`).

## 2. Requirements that the inventory breaks

- **Approval single use across hosts.** An approval is consumed by appending a consequential record to a ledger. Two hosts with two ledgers cannot see
  each other's consumption.
- **Ordering and chain across hosts.** A hash chain has one tail. Two writers on one chain must serialise on that tail.
- **Revocation and rotation during issuance.** Issuance reads the registry; a revocation committed on another host must be seen by the next issuance
  on every host.
- **Fail closed.** A host that cannot confirm the authoritative state must refuse, not guess.

## 3. Alternatives evaluated

| Option | Approval single use across hosts | Chain across hosts | Horizontal throughput | Verdict |
|---|---|---|---|---|
| A. Keep file ledgers; copy files between hosts | No: a copy can be used on two hosts | Forks under concurrent writers | Per host | Rejected |
| B. Shared filesystem (NFS) with `flock` | Only if the lock works on the mount | Yes, if the lock holds | Single writer | Rejected: `flock` over NFS is not a guarantee the requirements can rely on |
| C. One active Core (leader) per tenant, failover by a PostgreSQL advisory lease with fencing | Yes (one writer) | Yes | Single writer per tenant | **Not implemented. Not a safe mode.** A lease held in the same PostgreSQL cluster that can diverge does not prevent split brain (demonstrated by `test_stale_primary_must_not_authorize_after_promotion`, open). Fencing needs an external quorum-backed authority and fencing tokens checked by the store; see section 7. |
| D. PostgreSQL-authoritative ledger; every instance writes through transactions | Yes (unique row in the same transaction) | Yes (row lock on the tenant head) | Concurrent writers, bounded by the database | **Chosen target.** Phase 1 prototype in `rust/src/pg_ledger.rs` |
| E. Event sourcing with a consensus log outside PostgreSQL | Yes | Yes | High | Rejected for now: a new service and key custody, which the pilot cannot justify |

## 4. Chosen model (D), in detail

### 4.1 Tables (migration 0005)

- `ledger_heads (tenant_id PK, seq bigint, head_hash text)`: one row per tenant; the single tail of the chain.
- `ledger_events (tenant_id, seq, event_id, record_hash, prev_hash, event_json, PRIMARY KEY (tenant_id, seq), UNIQUE (tenant_id, event_id))`.
  The record format is the existing one: `record_hash = sha256(prev_hash || "\n" || event_json)`. Existing verifiers and exports keep working.
- `approval_consumptions (tenant_id, approval_event_id, consumed_by_seq, PRIMARY KEY (tenant_id, approval_event_id))`: the single-use gate.
- `issued_authorizations (tenant_id, event_id PK, authorization_json, issued_at)`: makes issuance idempotent per event.

Append-only: no UPDATE, DELETE, or TRUNCATE on the event table (triggers).

### 4.2 The consequential transaction (linearization point)

One transaction, in this order of lock acquisition:

1. `SELECT revision, digest FROM policy_revision_anchor WHERE policy_id = $1 FOR SHARE` (compare the caller-verified policy snapshot with the durable
   anchor; the caller must verify policy content before invoking the primitive).
2. `SELECT seq, head_hash FROM key_registry_anchor WHERE registry_id = $1 FOR SHARE` (compare the caller-verified registry snapshot with the durable
   anchor; registry events and key material are not yet loaded from PostgreSQL by this path).
3. `SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE` (the tenant's tail; serialises writers of the tenant).
4. Check the approval: the approval event exists in `ledger_events` for this tenant, is `approve`, is not revoked, and matches the call's tool and
   argument binding. (The primitive currently checks tenant-scoped existence; revocation and exact action/argument binding are not implemented.)
5. `INSERT INTO approval_consumptions (...)`: a unique violation means the approval was already consumed: refuse.
6. `INSERT INTO ledger_events (...)` with `seq = head.seq + 1` and the chained hash; `UPDATE ledger_heads`.
7. Sign the authorization over the record hash, with the registry key active at the head read in step 2, and the issue time from
   `transaction_timestamp()`. (The prototype signs with a caller-supplied function and the database time.)
8. `INSERT INTO issued_authorizations (...)`.
9. `COMMIT`. Only after commit is the signed authorization returned.

The anchored primitive locks in policy-anchor, registry-anchor, tenant-head order. Policy updates take the policy anchor `FOR UPDATE`; any future
registry update path must take the registry anchor `FOR UPDATE` and must not acquire these locks in reverse order. Isolation: READ COMMITTED with
explicit row locks. The locks, not the isolation level, give the linearization.

### 4.3 Linearization points

- A key rotation or revocation linearizes at its commit of the registry anchor row. A consequential transaction that read the registry head before that
  commit cannot commit after it: the anchor `FOR SHARE` lock waits for the rotation's `FOR UPDATE` to finish, and the rotation waits for in-flight
  `FOR SHARE` holders. A transaction that reads the head after the commit sees the new key state.
- A policy activation linearizes at its commit of the policy anchor row, with the same rule.
- An approval is consumed at the commit of its `approval_consumptions` row, in the transaction that also appends the consequential event.

### 4.4 Failure semantics

| Failure | Outcome |
|---|---|
| Process killed before commit | Nothing is recorded, nothing is returned; a retry is a new attempt |
| Process killed after commit, before the response | The record and the authorization are committed; the client gets no response. A retry with the same `event_id` returns the stored authorization (idempotent) without a second consumption |
| Database unavailable | Refuse (503). No authorization. No partial state |
| Database restart during issuance | The transaction rolls back or commits as a whole; the same rule as the first two rows |
| Network partition between a host and the database | The host cannot take locks and refuses; the other hosts continue |
| Stale instance (its registry or policy view is older than the anchor) | The step-1 and step-2 reads are current, not cached, so a stale view cannot authorize (phase 2 for steps 1 and 2) |
| Clock skew between hosts | Issue time and expiry come from the database clock; executors still apply their own skew allowance |
| Duplicate `event_id` | Unique violation: refused, or the stored authorization is returned if it was issued (see row 2) |

### 4.5 External side effects (not solved by the database)

The downstream action is outside AIGov. An executor that crashes after the action and before recording its receipt leaves an execution in doubt. The
store (`executions`, PostgreSQL) prevents a second execution of the same authorization, and reconciliation is required for the in-doubt case. The
database cannot make an external action exactly-once. This is residual R-9 and is unchanged by this design.

## 5. Migration (no silent migration, no discard)

1. **Import tool (to be built).** Reads an existing filesystem ledger read-only, verifies its whole chain (`verify_chain`), and inserts each record with
   its original `seq`, `prev_hash`, and `record_hash` into `ledger_events` inside one transaction per tenant. It writes an import manifest (source
   path, record count, head hash, SHA-256 of the source file) and never modifies the source.
2. **Verification after import.** The head hash in the database must equal the source's head. Mismatch refuses the import.
3. **Idempotence.** Re-running the import on an already imported tenant is a no-op when the heads match, and refuses when they differ.
4. **Cutover per tenant.** A tenant is switched to database mode only after its import is verified and the filesystem ledger is frozen (read-only).
5. **Rollback.** Before the first database-mode write, rollback is a configuration switch. After it, the filesystem ledger is behind, and rollback needs
   an explicit export from the database into the file (a documented procedure, not automatic).
6. **Existing single-host mode** keeps working unchanged until a tenant is switched.

## 6. Topologies

| Topology | Status |
|---|---|
| Single host, filesystem ledger (today) | Supported |
| Several hosts, one database, one active writer per tenant (mode C) | Designed; to be verified |
| Several hosts, one database, several writers per tenant (mode D) | Designed; prototype primitive only; not yet wired or verified |
| Several hosts sharing a filesystem ledger | **Not supported.** Documented as unsafe |
| Several hosts with ledger files copied between them | **Not supported.** Negative control in `docs/evidence/multi-host/` |

## 7. Threat model deltas

- **A database administrator** who can edit `ledger_events`, the anchors, and the consumption table together can rewrite history. The off-host head
  hash and the append-only triggers detect edits that do not recompute the chain. Recomputing the chain needs no key, so the chain is not
  authentication. This is the same residual as R-2 for the anchors.
- **A compromised host** holds the signing seeds of the keys it is allowed to use. Its authorizations are valid under the registry; revocation stops them
  at the next transaction on any host (step 2).
- **A stale or partitioned host** refuses, because the consequential transaction needs the database.
- **A replayed authorization** is bound to the `event_id`, the run, the tool, the argument digest, and the record hash; an executor refuses a mismatch.

## 8. What is implemented in this change

- The inventory above, verified against the code.
- A prototype of the consequential transaction core in `rust/src/pg_ledger.rs` (append, approval consumption, idempotent receipt, chain verification),
  with PostgreSQL tests for concurrent appends from four hosts, duplicate consumption, retry, signing refusal, uncommitted transactions, and an
  unreachable database, plus a check-then-act negative control.
- Negative controls for the current file model (`docs/evidence/multi-host/`).

## 9. What is not implemented (and why it is not claimed)

- The HTTP service does not use the database ledger yet. Wiring the policy and registry reads, the verification endpoints, the exports, and the bundle
  paths to the database is phase 2.
- Steps 1, 2, and the revocation and argument-binding parts of step 4 are phase 2.
- The import tool is designed (section 5), not built.
- Multi-host verification on separate containers with separate filesystems and network identities is phase 3. Until it runs, no multi-host guarantee
  in this document is verified end to end.
- Benchmarks of mode D against the single-host implementation are phase 3.

## 7. Reconciliation with the implementation (2026-11-29)

- **Durability.** Every database append verifies, on the primary and in its transaction, that the server is not a standby, that
  `synchronous_commit` waits for a standby, and that (default `AIGOV_DB_DURABILITY=sync`) a synchronous standby is streaming. Otherwise the
  append is refused with `DURABILITY_UNVERIFIED` and nothing is recorded. There is no fallback to asynchronous commits. `single_node` is an
  explicit opt-in with no standby; it is not zero-loss high availability. This is the availability-versus-durability trade-off: after a
  failover that leaves one server, issuance stops until a standby is attached or the operator chooses `single_node`.
- **Fencing.** Not implemented. Option C above is withdrawn. Split-brain prevention requires an authority outside the database cluster that
  can be unreachable without granting authority, plus fencing tokens validated at the store and infrastructure fencing of the old primary.
  Until that exists, operators must fence the old primary; Core does not detect a stale primary.
- **Event identifiers.** Unique per tenant (`UNIQUE (tenant_id, event_id)`, migration 0005). Migration 0009 removed the global index that
  migration 0007 had added. Duplicate lookups are tenant-scoped.

