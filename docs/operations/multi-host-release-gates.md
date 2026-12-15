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

- Separate Core processes, disposable PostgreSQL and etcd on one hosted CI runner. This exercises process-level concurrency and failure scenarios on a single machine; it is not evidence from separate physical hosts or a managed PostgreSQL provider.
- The current `Multi-host PostgreSQL authorization` run on the PR head is the source of truth for test counts and outcome; do not carry counts forward from an earlier commit.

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

Safety: the harness uses a database name containing `test` as a weak guard; this is not proof that the database is disposable.
It sends POST requests that write test ledger events and may create issued authorizations and approval-consumption rows. It also
reads counts from the configured database. It does not create or drop databases and does not start, stop, or signal processes.
Use only an isolated disposable database with test-only credentials; inspect and remove it after the run.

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

### Evidence available in the repository

- PgAuthorizationTransaction.tla is a finite abstraction of the authorization transaction. It separates transaction-local writes
  from durable views and models commit, abort, approval consumption, tenant retirement, duplicate retry, durability and disclosure.
- The recorded-approval relation is tenant-scoped as <<tenant, approval_id>>, matching the SQL lookup's tenant predicate.
  The event-type predicate is abstracted: only the model's RecordApproval transition populates that relation.
- append_stamped.map.json records the source-operation sequence and a reviewed action/assumption classification for each operation.
  The checker rejects an operation remapped to an unrelated but otherwise valid model action, as well as added, removed, reordered or
  changed operations. It also checks helper SQL classification.
- TLC checks finite-state invariants and action properties. Its successful run is bounded model checking of this abstraction, not a
  theorem about arbitrary states or about the concrete Rust program.

### What remains unproved

1. **No machine-checked refinement proof connects Rust/SQLx/PostgreSQL to TLA+.** The source map is manually reviewed. Its guard checks
   extracted operations and their classification; it does not derive Rust semantics or prove that SQL statements implement the model
   actions.
2. **Transaction and database semantics remain assumptions.** The TLA workspace abstracts MVCC visibility, SELECT ... FOR UPDATE
   behavior, unique-index enforcement, rollback on SQLx errors/process crashes, commit acknowledgment, server durability configuration,
   and WAL flush acknowledgment. PostgreSQL integration and crash tests exercise these cases but do not prove them.
3. **Concurrency is abstracted.** The TLA transaction has one globally active transaction. It does not model overlapping transactions,
   PostgreSQL isolation anomalies, lock queues, or the interaction between multiple tenants.
4. **Some source details are intentionally abstracted or assumed.** Duplicate retry outcome content is not modeled; database clock reads
   remain under A-CLOCK; server durability configuration and sync-mode behavior remain under A-DURABILITY/A-SYNC-MODE.
5. **Current-head CI must be checked after every change.** Historical TLC counts or test results from an earlier SHA are not evidence for
   the final PR head.

### Work required to close this gate

Provide a reproducible, machine-checked refinement argument for the concrete transaction implementation. It must state the abstraction
relation, cover every relevant Rust/SQLx branch and transaction boundary (including commit, rollback and error/crash paths), model or
justify concurrency and PostgreSQL assumptions, and fail under negative controls that alter those semantics. Acceptable evidence could
come from a verified Rust implementation or a sound extraction/proof pipeline with validated PostgreSQL assumptions. The current map,
tests and TLC model are useful evidence inputs, but they do not yet meet this acceptance criterion. Gate 3 remains NEHOTOVO.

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
