# Multi-host Core: release gate status, runbooks, and claim boundaries

Status date: 2026-12-01. Scope: PR #553 (`feat/multi-host-core-integration`). This document is the evidence
index for the open release gates. It records what is established, what is blocked, and the exact input each
blocked item needs. It does not claim any gate that lacks the evidence named here.

Status vocabulary: **HOTOVO** (evidence attached), **NEHOTOVO** (work remaining that can be done without external
input), **BLOCKED** (needs access, budget, a partner, or an auditor that is not available to this work).

## Status matrix

| # | Gate | Status | Evidence / blocker |
|---|------|--------|--------------------|
| 1 | Distributed authorization on separate physical/cloud hosts and managed PostgreSQL | **BLOCKED** | No authorized host pair or managed PostgreSQL is available to this work. Harness and runbook: section 1. The Kubernetes one-replica guard stays. |
| 2 | Cross-organization trusted-key exchange with an independent organization | **BLOCKED** | No partner organization has been contacted or has agreed. Protocol and test package: section 2. Internal two-registry tests do not satisfy this gate. |
| 3 | Formal refinement from the model to Rust/PostgreSQL | **NEHOTOVO** | Bounded TLC results exist for both models. No machine-checked or tool-supported implementation-to-model link exists. Claim boundary: section 3. |
| 4a | Independent security audit | **BLOCKED** | No authorized auditor or agreed scope. Internal scans (`cargo-audit`, `pip-audit`, `secret-scan`, `security-scan`) are not an independent audit. |
| 4b | Staging source revision and image provenance | **BLOCKED** | The Core `/health` response now includes `build_revision`; the staging image build passes the requested SHA, and the live verifier compares it with an expected full SHA. No authorized staging deployment or live verification was performed; required staging URL/key/revision configuration is absent. Section 4. |
| 4c | Final-head CI | see the PR checks | Checked against the actual head SHA, not counts from an earlier head. |

Nothing in this document marks a gate HOTOVO that the table does not support.

## 1. Distributed authorization: runbook and harness requirements (gate 1, BLOCKED)

### What the existing evidence covers

- Real Core processes, disposable PostgreSQL, etcd, and one container on a single hosted runner
  (`Separate Core processes, failure recovery, and failover`, 110 tests on the earlier head).
- Concurrent authorization, single-use approvals, idempotent retry, promotion/rejoin, fencing, and `pg_rewind`
  on one host.

### What it does not cover

- Two genuinely separate machines with independent network identities.
- A managed PostgreSQL service with its own failover, backup, and network controls.
- Host, network-partition, and database-failover faults injected across machines.

### Required input to unblock

1. Two host identities the work is allowed to create or use: cloud account or project, region/zone, and a
   budget ceiling approved in writing for compute, managed PostgreSQL, egress, and teardown.
2. The managed PostgreSQL provider, version, and HA tier to test.
3. Written approval to run destructive fault injection (host kill, network partition, database failover) in
   those accounts.
4. Confirmation that the Kubernetes deployment stays at one replica until the evidence passes.

### Acceptance steps once inputs exist

1. Record the exact commit SHA, the topology (host IDs, regions, IP families), the database provider, version,
   and HA configuration, and the test commands.
2. Run concurrent authorization from both hosts against one managed database; assert single-use approvals and
   idempotent retry return the original result.
3. Kill the primary host mid-authorization; assert no duplicate authorization is disclosed and a rejoin is
   fenced.
4. Partition the hosts; assert the minority side refuses new authorizations.
5. Fail over the managed database; assert durability of acknowledged authorizations.
6. Save raw logs, the ledger export, `verify_chain` output, and the topology record as run artifacts, and link
   them from the PR.

### Runbook for the external-host harness (python/tests/test_distributed_external_hosts.py)

Inputs (all supplied by the operator, none created by this repository):

1. `AIGOV_TEST_EXTERNAL_HOSTS`: two or more base URLs of Core processes on separate hosts, sharing one managed database.
2. `AIGOV_TEST_EXTERNAL_DB_URL`: the managed PostgreSQL URL. The database name must contain `test`; use a disposable database.
3. `AIGOV_TEST_EXTERNAL_PAIRS`: one `approval_event_id:tool_call_id` pair per consuming test (race and retry). Each approval
   must already be recorded as `human_approved` for the same run and AI system (`AIGOV_TEST_EXTERNAL_RUN_ID`,
   `AIGOV_TEST_EXTERNAL_AI_SYSTEM`, `AIGOV_TEST_EXTERNAL_TOOL`).
4. `AIGOV_TEST_EXTERNAL_AGENT_KEY`: the agent key configured on the hosts.

Run: `cd python && AIGOV_TEST_EXTERNAL_HOSTS=... AIGOV_TEST_EXTERNAL_DB_URL=... AIGOV_TEST_EXTERNAL_PAIRS=... python3 -m pytest tests/test_distributed_external_hosts.py -rs -v`

Expected output: three tests pass. Without the inputs all three are reported as SKIPPED and that is not evidence.
A failure prints the HTTP status and body of every host response, so the failing host is identifiable.

Safety: the harness refuses a database name that does not contain `test`, sends only one request per attempt, and writes
nothing except the approval consumption that the hosts themselves perform. It does not start, stop, or signal any process,
and it does not drop databases. Cleanup is the operator's responsibility (drop the disposable database after the run).

Local evidence (not separate hosts): two Core processes started by the local harness against one PostgreSQL 16 database
passed 3/3 (see the PR). This verifies the harness logic only.

Not covered by this harness: host or network failure, failover and rejoin, the synchronous standby mode, and disclosure
before durability. Those require fault injection on the separate hosts and an explicit approval of the destructive test.

## 2. Cross-organization trust exchange: protocol and test package (gate 2, BLOCKED)

No partner organization has been contacted. Nothing in this section has been sent to anyone.

### Partner inputs needed

- Partner organization name and a named technical contact (role is enough for the protocol).
- The partner's trust-root public key and the fingerprint they will publish out of band.
- Written agreement to exchange signed registry and log data for the test window.

### Protocol

1. **Bootstrap.** Each side pins the other's root. The pinned root is recorded in the PR with its fingerprint,
   obtained out of band (not from the exchange channel).
2. **Exchange.** Each side publishes a signed key registry and a signed log head. The other side verifies
   the signature against the pinned root only.
3. **Rotation.** One side rotates a key and publishes a registry version signed by the old key. The other side
   accepts it only if the chain links to the pinned root.
4. **Revocation.** One side revokes a key. Later authorizations under that key are refused. Historical
   verification of authorizations issued before revocation still succeeds.
5. **Negative tests.** Wrong root refused; a modified registry entry refused; a stale registry (older version than
   already seen) refused; a truncated or reordered log refused.

### Evidence to record

- Partner root fingerprint and how it was verified out of band.
- Tested commit, exact commands, and sanitized outputs (no private keys, no secrets).
- Date and both parties' confirmation of the exchange.

### Consumer-side harness (python/tests/partner/consumer_verify.py)

The second organization runs `consumer_verify.py` with only the supplier's public handoff: the trust file, the exchanged
event log, the anchor sequence and head, an optional authorization, and the expected fingerprint. The fingerprint is the
SHA-256 of the canonical trust file. It must be obtained out of band (by a channel other than the exchange), compared by a
person, and recorded before the exchange is trusted. The script never reads supplier state and needs no private keys.

It refuses: a fingerprint mismatch (exit 2), a tampered or truncated log, an unpinned key, a rolled-back anchor below the
consumer's recorded anchor (exit 1). `python/tests/test_partner_consumer_verify.py` plays the supplier and runs the consumer
in a separate process with only the handoff directory; 4 tests pass locally. This is an internal demonstration of the
mechanics. It is not an exchange with an independent organization.

## 3. Formal refinement: claim boundary (gate 3, NEHOTOVO)

### What is established, and by what

| Claim | Basis | Strength |
|-------|-------|----------|
| `PgAuthorizationTransaction.tla` has no reachable violation of `SingleUse`, `AtomicConsumption`, `AuthorizationLedgerAgreement`, `PendingClearedWhenIdle`, or `NoPartialWrites` over the finite configuration | TLC 1.7.4, 91,712 distinct states, CI run on `b8891bf` | bounded model checking |
| The step-simulation refinement holds over that configuration | TLC, same run | bounded model checking |
| `ApprovalLedger.tla` safety over its scenario | TLC 1.7.4, 15,680 distinct states | bounded model checking |
| The mutant that writes `issued` early in `AppendEventAndHead` is caught | local TLC run, invariant `AuthorizationLedgerAgreement` violated | sanity check of the property |
| The operation sequence of `append_stamped` (SQL statements and control operations, in order) equals the reviewed map, and every model action on the path is covered or justified | `scripts/check_pg_refinement_map.py`, `formal/refinement/append_stamped.map.json`, 28 operations | checked by the operation-level map (sequence equality, not a proof) |
| The map checker rejects deliberate mutants (commit before signing, reservation removed, policy check moved, lock downgraded, unmapped statement, head update removed, stale action names) | `python/tests/test_pg_refinement_map.py`, 11 tests, run in `formal-invariants` | mutation evidence for the checker |
| The migrations enforce the keys and triggers the model relies on, on a real PostgreSQL | `scripts/check_pg_schema_invariants.py`, `formal/refinement/schema_invariants.json`; negative controls in `python/tests/test_pg_schema_invariants.py` | checked against PostgreSQL 16 locally; CI run in `multi-host-postgres-ci` |
| The append path behaves as the map says on a real PostgreSQL (commit, rollback, single-use, duplicates, anchors) | `rust/tests/pg_ledger_pg.rs`, 16 tests with `--ignored`, `AIGOV_DB_DURABILITY=single_node` | implementation tests, PostgreSQL 16 locally; the `sync` mode needs a standby and is not verified here |
| The Rust HTTP lifecycle works on real processes and PostgreSQL in one runner | Rust/Python integration tests | implementation test, one host |

### What is not established

1. **No proof links the Rust code to the model.** The refinement is a manually reviewed correspondence. The
   guard checks text order, not semantics.
2. **PostgreSQL semantics are assumed, not proven.** The model assumes that uncommitted writes are invisible,
   that `SELECT ... FOR UPDATE` on `ledger_heads` serializes a tenant's appends, that `FOR SHARE` on the anchor
   tables makes a concurrent anchor move wait, that a rollback on error or crash discards every staged write, and
   that a unique index on `(tenant_id, approval_event_id)` enforces single use. None of these is machine-checked
   here.
3. **Isolation level is not modeled.** The model serializes one transaction per tenant head. Behavior under
   READ COMMITTED with concurrent readers outside the lock is covered only by the integration tests.
4. **Model/implementation gaps found while writing this section** (not yet resolved):
   - `PgAuthorizationTransaction.tla` has no duplicate-retry path. The Rust code returns the stored result on a
     duplicate `event_id` (`pg_ledger.rs` step 3). The model's `Begin` requires `r \notin issued`, so a retry is
     not represented.
   - The model does not represent the tenant-retirement check (`tenant_cutover_log`), the post-commit standby
     flush barrier (`confirm_standby_flush`), or the database clock (`clock_timestamp`).
   - `ApprovalLedger.tla` states idempotent retry preservation, but `PgAuthorizationTransaction.tla` does not
     model it, so the two models do not cover the same property.
5. **Crash behavior is modeled as `Abort`.** A process crash at `pg_before_commit` is assumed to behave as
   rollback. This is an assumption about PostgreSQL, not a tested result of the model.

### Model gaps after this revision

- G1 retirement check, G4 recorded-approval check: now modeled as guards of CheckPolicyAndApproval (TLC checks
  ApprovalsWereRecorded and NoAppendForRetiredTenant on mutants and on the model).
- G2 duplicate path: modeled as a write-free action (RetryIssued). The content of the stored response is not modeled.
- G3 disclosure: modeled as Disclose (requires a durable record); the standby acknowledgement is MakeDurable. The
  single_node mode skips the barrier by design (A-SYNC-MODE), so the ordering is claimed for the sync mode only.
- Still unmodeled and registered: the clock reads (A-CLOCK) and the server durability configuration (A-DURABILITY).

### What would close the gate

A sound verification approach for the concrete code: either a verified Rust state machine with a proof
obligation per transition, or an explicit extraction of the transaction's operations into a model checked against
the SQL statements, plus a stated and tested list of PostgreSQL assumptions (item 2 above), each with a failing
mutant. Until then, the gate remains NEHOTOVO.

## 4. Release gates: audit and staging provenance (gate 4, BLOCKED)

### Independent audit

- Required: an external auditor, agreed scope, and a named report. Not available to this work.

### Staging provenance

The Core health handler returns `build_revision`, compiled from `AIGOV_BUILD_REVISION`. The staging build and publish
steps now pass the requested commit SHA to that build argument. The live verification harness compares the reported
revision with an explicit expected 40-character SHA (`--expected-build-revision` or
`AIGOV_STAGING_EXPECTED_REVISION`) and fails on a mismatch or `unknown`.

The live deployment remains unverified:

- The prior read-only probe recorded on 2026-11-24 observed the older staging instance returning `{"ok":true}`.
  It did not establish the running commit or image digest.
- No staging deployment was run from this work, and no existing deployment was modified.
- The protected live-staging workflow did not run because `AIGOV_STAGING_BASE_URL` and its deployment credentials
  are not configured. The staging-deploy workflow remains fail-closed and is not authorized to change a provider.
- The user has ruled out Railway for staging. The Railway-specific historical runbook is not an approved deployment path.

### Required input to unblock

1. An authorized non-Railway staging endpoint and its API key, configured in the protected GitHub staging environment.
2. The exact full commit SHA expected to be deployed, set as `AIGOV_STAGING_EXPECTED_REVISION`.
3. A read-only deployment record exposing the image digest, or an approved deployment path that records the digest.

The live check must report the expected source revision and correlate it with the deployed image digest before gate 4b can be HOTOVO.

## 5. Kubernetes guard

The one-replica `Recreate` guard stays in place. Removing it requires the gate 1 evidence above.
