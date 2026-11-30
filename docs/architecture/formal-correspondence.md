# Formal implementation correspondence (R06, R10)

This document states precisely what is machine-checked, what is tested, and what is unproven. It does not claim a refinement proof between
the models and the implementation. Read it before citing any formal result as evidence of correctness.

## Models

| Model | File | Abstracts | Checked configuration |
|---|---|---|---|
| Approval ledger (from PR #537) | `formal/ApprovalLedger.tla`, `formal/approval-ledger-scenario.json` | PostgreSQL consumption, authorization records, ledger, retries, revocation | 2 cores, 1 tenant, 1 approval, 2 requests, 2 bindings, 2 policies, 2 keys, epoch bound 3. 15,680 distinct states, no error |
| Fencing and promotion (new) | `formal/FencedAuthority.tla` | Authority epochs, fencing of a node, promotion, rejoin, issuance, target apply, accepted epoch | 2 nodes, 2 authorization ids, epoch bound 2. 2,783 distinct states to depth 21, no error |

Both are run with TLC v1.7.4 (`docs/evidence/formal/2026-11-30/TOOL.txt`). The approval-ledger run uses the repository's renderer
(`scripts/render_approval_ledger_tlc.py`), the same as CI.

## Machine-checked (TLC, bounded)

- **Procedure model:** `AtMostOneWritablePrimary`, `MonotoneApply`, `IssuedNotFromTheFuture` hold for the bounded configuration.
- **Approval ledger:** `TypeOK`, `SingleUse`, `AtomicConsumption`, `AuthorizationLedgerAgreement`, `BoundApprovalAndPolicy`,
  `RetryCannotRewrite` hold for the bounded configuration.
- **Mutation evidence** (the checks can fail):
  - Negative control: promotion without the fence precondition violates `AtMostOneWritablePrimary`.
  - M1: removing the epoch guard on target writes violates `MonotoneApply`.
  - M2: ignoring fencing in `Writable` violates `AtMostOneWritablePrimary`.
- **Reachability evidence** (the models are not vacuous): each procedure step is reachable (issuance, second acquisition, epoch-2
  issuance, promotion), and approval consumption is reachable in the ledger model. A defect of this kind was found and fixed during this pass;
  see `docs/evidence/formal/2026-11-30/CORRECTION.md`.

## Tested (Rust Core, Python executor, real processes)

| Invariant (model name) | Implementation | Test that exercises it |
|---|---|---|
| Single consumption of an approval (`SingleUse`) | `rust/src/pg_ledger.rs` (`approval_consumptions`), multi-host HTTP | `test_concurrent_consumption_across_hosts_authorizes_exactly_one` |
| Atomic consumption and record (`AtomicConsumption`) | `pg_ledger.rs` append transaction | `test_a_host_killed_mid_consumption_cannot_leave_a_second_authorization` |
| Retry cannot rewrite (`RetryCannotRewrite`) | `duplicate_response` | `test_a_retry_with_a_different_request_principal_or_tenant_discloses_nothing` |
| Epoch in the signed payload (`BoundApprovalAndPolicy`, epoch binding) | `execution_authorization.rs` (`fencing_epoch`) | `test_issued_authorization_carries_the_current_epoch...` |
| Stale epoch never accepted (`IssuedNotFromTheFuture`, current-epoch rule) | `fencing_authority.py` (`authorization_accepted`), `fencing.rs` | `test_authority_transfer_makes_the_old_epoch_stale...` |
| Monotone apply at the target (`MonotoneApply`) | `python/aigov_py/fenced_target.py` (`apply_mutation`) | `test_fenced_target_dpv.py` (11 tests), including concurrent writers |
| Single writable primary (`AtMostOneWritablePrimary`) | `python/aigov_py/failover.py`, `infra_fencing.py` | `test_failover_cycle_dpv.py`, `test_failover_scenarios_dpv.py`, `test_infra_fencing_dpv.py` |

## Not covered by any machine check

- **Refinement.** Nothing shows that the Rust Core or the Python executor implements the model's transitions. The shared scenario JSON and
  the HTTP test give a concrete conformance example for the approval ledger only.
- **Shared traces.** A trace produced by TLC is not replayed through the Rust Core or the Python executor. This is not built. The status of
  R06 is therefore **incomplete**.
- **Unbounded instances.** Every result above is for the stated constants. Larger instances are not checked.
- **Environment assumptions.** etcd linearizability, PostgreSQL durability and replication semantics, the operating system clock, and the
  signature scheme are assumed, not modelled.
- **Interrupted promotion and stale-primary recovery in the model.** The model has promotion and rejoin, but not the interleaving of a crash
  inside `pg_ctl promote`, nor the timeline check. Those are tested on real processes (`test_failover_scenarios_dpv.py`), not model-checked.
- **Acknowledged WAL.** The model does not model replication lag or the acknowledgement barrier. The barrier is tested
  (`test_pg_durability_dpv.py`) and is not model-checked.

## Summary

Machine-checked: the bounded safety invariants listed above, with mutation and reachability evidence. Tested: the same invariants in the
implementation, on real processes, with named tests. Unproven: refinement, unbounded instances, environment assumptions, trace replay.
