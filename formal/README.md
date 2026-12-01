# Bounded authorization model

`ApprovalLedger.tla` checks a finite abstraction of the safety properties relevant to PostgreSQL-backed authorization:

- one approval can be consumed by at most one committed authorization;
- approval consumption, issued request, authorization record, and ledger record move atomically;
- each authorization retains the approval, policy revision, signing key, node, and fencing epoch used at issue time;
- an idempotent retry preserves the original result, while a retry with a changed binding is a refusal;
- authority transfer increments the fencing epoch, and revoked approvals or keys cannot authorize a new operation.

`approval-ledger-scenario.json` supplies the finite identifiers used by TLC and by the HTTP integration test in `python/tests/test_pg_multihost_http.py`. The test executes first request, same-request retry on another Core process, and a distinct request attempting to reuse the approval. TLC explores all bounded interleavings over the supplied domains, not just that trace.

Run locally:

```sh
python3 scripts/render_approval_ledger_tlc.py \
  formal/approval-ledger-scenario.json /tmp/ApprovalLedger.cfg
java -cp /path/to/tla2tools.jar tlc2.TLC -workers 2 -deadlock \
  -config /tmp/ApprovalLedger.cfg formal/ApprovalLedger.tla
```

The GitHub workflow downloads the pinned TLA+ tools v1.7.4 artifact, verifies its SHA-1 checksum, generates the configuration, checks invariants, and uploads the TLC log.

## Assurance boundary

This is bounded model checking of an abstract state machine. The shared JSON fixture and HTTP test improve traceability and provide a concrete conformance example, but do **not** prove refinement, equivalence, or correctness of the Rust implementation. The Rust HTTP test runs separate Core processes and disposable PostgreSQL on one GitHub-hosted runner. It does not establish behavior across physical hosts or a managed PostgreSQL service. Those remain release gates; Kubernetes must stay at one replica until independently exercised in that environment.

## PostgreSQL transaction abstraction

`PgAuthorizationTransaction.tla` adds a bounded state machine for the consequential authorization path in
`rust/src/pg_ledger.rs::append_stamped`: head lock, policy and registry pins, duplicate/policy/approval checks,
approval reservation, event and head writes, signing, commit, and abort. Its state separates durable database views from transaction-local workspace views. Approval consumption, event/head insertion, and authorization signing update only the workspace before commit. `Commit` publishes the workspace atomically; `Abort` discards it and preserves durable views. TLC checks workspace typing, equality of workspace and durable views while idle, rollback invisibility, no partial durable writes, and the finite step-simulation property in `PgAuthorizationTransaction.cfg`. The refinement property requires every
concrete step to leave the database views unchanged or to match one abstract append (TLC accepts only action-level
properties in this position, so the usual `Spec => AbstractSpec` form was not used).

## Operation-level map (checked)

`formal/refinement/append_stamped.map.json` lists, in order, every transaction operation of
`append_stamped`: each SQL statement (its normalized text), each transaction begin/commit/rollback, the policy check,
the signing call, and the durability barrier. Each operation is either mapped to a model action, or marked
`unmodeled` with a registered gap, or marked `test_only` (fault-injection points).

- `scripts/check_pg_refinement_map.py` extracts the sequence from `rust/src/pg_ledger.rs` and requires it to equal the
  reviewed map exactly. Any added, removed, reordered, or edited statement fails until the map is reviewed. It also
  checks that every mapped model action is defined in `PgAuthorizationTransaction.tla`, and that every path action of the
  model is covered or has a written justification (`Abort` is implicit: it is the error path that drops the transaction).
- `python/tests/test_pg_refinement_map.py` applies deliberate mutants (commit before signing, approval reservation
  removed, policy check moved, lock downgraded, unmapped statement, head update removed, stale action names, and a valid
  existing action mapped to the wrong SQL operation). The checker now requires each source operation to match an explicit
  reviewed `(kind, status, model_action, assumption)` classification; helper SQL stays classified under `A-DURABILITY`.
- `scripts/check_pg_schema_invariants.py` applies the shipped migrations to a real PostgreSQL database and checks the
  primary and unique keys and the append-only triggers listed in `formal/refinement/schema_invariants.json`. A missing key
  or trigger fails. Without `AIGOV_TEST_PG_ADMIN_URL` the check is not run and is reported as such.

Assumptions (A-*) and open gaps (G-*) are registered in the map file. The map is a reviewed correspondence, not a proof:
it checks the operation sequence, not that Rust, SQLx, and PostgreSQL behave as the model describes. The workspace is a model of uncommitted writes; it does not execute SQL or encode PostgreSQL MVCC, isolation anomalies, constraints, process crashes, or SQLx error paths. A machine-checked proof that the concrete Rust/SQLx/PostgreSQL behavior refines this machine is still required; this change does **not** close the original Rust-refinement criterion. The crash-consistency
and integration tests exercise the assumptions; they do not prove them. The original Rust-refinement criterion remains open.

Recorded approvals are modeled as tenant/approval pairs, matching the tenant-scoped SQL lookup; the event-type predicate is abstracted by the `RecordApproval` transition. Modeled since the last revision: the recorded-approval check (guard in CheckPolicyAndApproval), the tenant retirement check
(same guard), the duplicate path as a write-free action (RetryIssued), and the disclosure ordering (Disclose requires a
durable record; MakeDurable is the standby acknowledgement). TLC checks ApprovalsWereRecorded,
DisclosureRequiresDurability, and NoAppendForRetiredTenant. The response content of the duplicate path is not modeled.

Unmodeled and registered: the clock reads (A-CLOCK) and the server durability configuration (A-DURABILITY, A-SYNC-MODE:
in single_node mode the barrier is skipped by design). Assumptions A-ROLLBACK, A-LOCK, and A-UNIQUE are checked or
tested, not proven.
