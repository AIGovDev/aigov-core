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
approval reservation, event and head writes, signing, commit, and abort. Its identity mapping projects the staged
state onto the four committed database views. Pre-commit stages and abort must stutter under that projection; commit
must match one atomic abstract append. TLC checks the safety invariants, the no-partial-write action property, and the step-simulation refinement
property over the finite configuration in `PgAuthorizationTransaction.cfg`. The refinement property requires every
concrete step to leave the database views unchanged or to match one abstract append (TLC accepts only action-level
properties in this position, so the usual `Spec => AbstractSpec` form was not used).

`scripts/check_pg_ledger_refinement.py` is a source-order guard: it fails if the named Rust transaction milestones
are removed or reordered. It is not a proof of Rust semantics, SQLx behavior, or PostgreSQL isolation/rollback.
The mapping is still a manually reviewed abstraction, and the model serializes one transaction at a time around the
tenant-head lock. Therefore this advances the proof evidence, but does **not** close the original Rust-refinement
criterion. A proof that the concrete Rust/PostgreSQL behavior refines this machine is still required.
