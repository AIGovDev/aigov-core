# Formal correspondence: what is checked, what is replayed, what is not claimed (R06, R10)

This document states the evidence for the link between the TLA+ models and the implementation. It does not claim a refinement proof.
Every item below names the file that backs it. Model results are bounded, and they are for the constants stated.

## 1. Models and machine checks (TLC v1.7.4, tool SHA-256 936a2620…e050e88)

| Model | Constants | Result (raw output in `docs/evidence/formal/2026-12-01/`) |
|---|---|---|
| `FencedAuthority.tla` (faithful, R-10 per-node record), Ids {a,b,c}, MaxEpoch 2 | 2 nodes | Invariants hold: `TypeOK`, `AtMostOneWritablePrimary`, `MonotoneApply`, `IssuedNotFromTheFuture`, `RecordSound`. 107,433 distinct states (`docs/evidence/formal/2026-12-02/logs/tlc-faithful.log`) |
| `FencedAuthority.tla` (faithful), Ids {a}, three nodes | 3 nodes, concurrent promotions of two standbys | Invariants hold. 81,928 distinct states (`logs/tlc-3node.log`) |
| mutant M1: epoch guard removed on target writes (`mutants/M1-no-epoch-guard.tla`) | as above | `MonotoneApply` violated (`logs/tlc-m1.log`, `-continue`; 133,653 states in the exported graph) |
| mutant M2: the authority does not require the fence record to be `fenced` (RequireFence = FALSE) | as above | No invariant violated (`logs/tlc-m2.log`, 107,433 states). The defect is visible only in traces (see section 4) |
| mutant M3: promotion does not consult the per-node record (RequirePromoteFence = FALSE) | as above | `AtMostOneWritablePrimary` violated (`logs/tlc-m3.log`, `-continue`; 126,117 states in the exported graph); also `logs/tlc-mechanical.log` (the first violation) |
| mutant M4: a node is recorded as fenced without a physical stop (RecordRequiresFence = FALSE) | as above | `AtMostOneWritablePrimary` violated (`logs/tlc-m4.log`, `-continue`; 205,524 states; first violation in `logs/tlc-record-control.log`) |
| negative control: all three requirements FALSE | as above | `AtMostOneWritablePrimary` violated (`logs/tlc-negative.log`) |
| `ApprovalLedger.tla` (faithful), the shared scenario constants | 2 cores, 2 requests, 2 bindings, 2 policies, 2 keys | Invariants hold: `SingleUse`, `AtomicConsumption`, `AuthorizationLedgerAgreement`, `RetryCannotRewrite`. 14,144 states after the R-9 model changes (`docs/evidence/formal/2026-12-02/tlc-ApprovalLedger-faithful.log`; before them, 15,680 states in `invariants-ApprovalLedger-faithful.txt`) |
| `ApprovalLedger` mutant (approval may be consumed again) | as above | `SingleUse` violated; 224,576 states (`invariants-ApprovalLedger-reuse-mutant.txt`) |
| `WalAck.tla` (new), the acknowledgement barrier | MaxLsn 1 | Invariants hold: `TypeOK`, `NoAckWithoutFlush`, `NotBoth`. 12 states (`invariants-WalAck-faithful.txt`) |
| `WalAck` mutant (release without the standby flush) | as above | `NoAckWithoutFlush` violated; 14 states (`invariants-WalAck-mutant.txt`) |
| `PgAuthorizationTransaction.tla` (other session, PR #553 branch) | per its cfg | Its own refinement check between two TLA+ modules. Not replayed by this work |

## 2. Reachability

Every step of every trace is an edge that TLC explored, or a probe that the graph disables. The generators (`scripts/formal/generate_traces.py`,
`generate_ledger_traces.py`, `generate_wal_traces.py`) refuse a "do" step that is not an edge, and refuse an ambiguous edge (one with no unique
label). Each trace file is regenerated from its committed graph and compared with the committed file (`test_shared_traces_consistency_dpv.py`).
The procedure-level reachability probes for `FencedAuthority` (every step reachable; corrected after a vacuous first run) are in
`docs/evidence/formal/2026-11-30/reachability/`.

Edge labels are inferred from the state change of each edge, so the labels are not hand-written. The fencing graph (2 nodes, Ids {a,b,c}) has 424,652 labelled
transitions with no ambiguity (every label is inferred from one state change); the ledger graph has labelled transitions for every state-changing action; the WAL graph is labelled the same way.

## 3. Replays: the same traces, on real components

Each model step is executed through the implementation's own entry point. After each step the outcome (accepted, refused, duplicate) and the
observable state are read back from the real system and compared with the model's post-state. A mismatch is a divergence.

| Traces | Model actions | Real components | Result |
|---|---|---|---|
| `fencing-faithful` (9 scenarios: transfer, stale refusal, duplicate, interrupted promotion with two interruption points, rejoin, stale primary, and the negative controls M2–M4) | Acquire, Revoke, Fence, RecordFence, FenceBegin, FenceEnd, Promote (gated), Rejoin, Issue, Apply, Advance, crash, probes | etcd quorum (3 members), PostgreSQL primary and synchronous standby, one Core per node, fenced target tables; the replay's `Promote` is the promotion gate itself (`promote_candidate`) | All 9 reproduced step by step (`test_shared_traces_fencing_dpv.py`, 15 tests with the mutant detections) |
| `approval-faithful` (7 scenarios) | Acquire, Authorize, RetrySame, RejectDifferentRetry, RevokeApproval, RotateKey, RevokeKey, LoseAuthority, ActivatePolicy, TransferAuthority, probes | real Core processes in registry mode over HTTP; PostgreSQL ledger (`approval_consumptions`, `issued_authorizations`); signed registry (PostgreSQL anchor); signed policy bundles; etcd authority with the fence record | All 7 reproduced step by step, with the policy, key and holder compared (`test_shared_traces_approval_dpv.py`) |
| `wal-faithful` (3 scenarios) | Commit, Freeze, Resume, StandbyFlush, Release, Timeout, probes | synchronous PostgreSQL pair (standby frozen with SIGSTOP), one Core in Sync mode | All 3 reproduced (`test_shared_traces_wal_dpv.py`) |

What the replay compares, and what it cannot compare:
- Outcomes and states are compared exactly, except the fields the flush and the answer make inseparable at a running standby (documented in
  `test_shared_traces_wal_dpv.py`): standbyFlush at a running Commit or Resume, and released/refused at a running Commit, Resume, or StandbyFlush.
  Frozen steps are compared in full.
- Probes with predicate semantics (the retry actions of the ledger, which leave the state unchanged) expect the duplicate or the refusal
  only when the model enables them. Otherwise nothing is sent.
- The fencing model's epochs are the numbers 1, 2, ... in acquisition order. The authority's epochs are etcd revisions, mapped by acquisition.

## 4. Mutation controls

Each control must be detected at the exact step where the faithful model refuses what the mutant allows.

| Mutant | Trace | Detected at | Test |
|---|---|---|---|
| M1 (no epoch guard on target writes) | `stale_mutation_refused_at_the_target`, step `Apply(b,1)` | the implementation refuses the stale mutation (epoch 1 after epoch 2 was accepted); the mutant had predicted acceptance | `test_a_mutant_is_detected_at_exactly_the_step_the_faithful_model_refuses[m1-…]` |
| M2 (the takeover does not require the fence record to be `fenced`) | `takeover_before_the_lease_fence_is_refused`, step `Acquire(n2)` after `Revoke`, before `FenceEnd` | the implementation refuses the takeover; the mutant had predicted acceptance | `[m2-…]` |
| M3 (promotion does not consult the per-node record) | `promotion_without_record_is_refused`, step `Promote(n2)` while `n1` is stopped but not recorded | the gate refuses the promotion; the mutant had predicted acceptance | `[m3-…]` |
| M4 (a node recorded as fenced while still running) | `record_without_physical_fence_is_refused`, step `RecordFence(n1)` while `n1` runs | the implementation refuses the record; the mutant had predicted acceptance | `[m4-…]` |
| Ledger reuse mutant | `single_consumption_then_retries`, step `Authorize(call-2, approval-1)` | the Core refuses an approval that is already consumed | `test_a_reused_approval_mutant_is_detected…` |
| WAL release-without-flush mutant | `refused_while_the_standby_is_frozen`, step `Release` | the Core holds the answer while the standby is frozen | `test_a_release_without_flush_mutant_is_detected…` |

## 5. Defects the replays found (and what they changed)

1. **The fencing procedure model was vacuous at first** (corrected earlier; `docs/evidence/formal/2026-11-30/CORRECTION.md`). Reachability probes
   are now part of the procedure.
2. **Rejoin wrote into a running primary's data directory (A11).** A refused rejoin changed `postgresql.auto.conf` and `standby.signal` before
   failing to start the server. Fixed: the procedure refuses before any write. Regression test: fails on the previous code.
3. **A consequential write could wait without a timeout (A12).** The synchronous commit waited inside PostgreSQL, and `statement_timeout`
   did not interrupt it. The barrier timeout never ran. Fixed: the commit is local and the bounded barrier is the only standby wait; nothing is
   disclosed before the standby has the commit's WAL position. Measured: DURABILITY_NOT_CONFIRMED at the configured timeout. Regression: the
   frozen-standby trace fails on the previous code.
4. **The lease fence completed without the holder's node being stopped and recorded (R-10).** The record moved to `fenced` after a lease
   revocation alone. Fixed in both implementations: `end_fence` (Python) and `fence_current` (Rust) require the node's record, and the
   Rust authority now names the holder in the record. Regression: `test_fence_record_r10`, `fence_record_etcd`, and the replay's M2 control.
5. **The promotion did not check the other primaries.** The procedure fenced only the node it was told about. Fixed: the promotion gate
   (`promotion_gate`) refuses while any other current primary is not recorded, and it is exclusive. Regression: `test_promotion_gate_r10`
   (concurrent promotion, quorum loss, crash, negative control) and the replay's M3 and M4 controls.

## 6. Not claimed

- **No refinement proof.** The replays show that sampled traces of the models are reproduced by the implementation. They do not show that every
  behavior of the implementation is a behavior of the model, or the reverse.
- **Bounded instances.** Every model result is for the constants in section 1. The traces are walks through those graphs, not all of them.
- **Model changes made to match the implementation (R-9).** The ApprovalLedger model was changed in three places, and each change is
  described where it is made in `formal/ApprovalLedger.tla`: `ActivatePolicy` is enabled only while no node holds the authority (a policy takes
  effect at a Core start, and a start acquires the authority); `RetrySame` requires the record to be from the current epoch (after a takeover the
  Core refuses the retry); the state projection records the policy and key of each authorization. The first two were found by the replay.
- **Actions replayed with a real mapping:** Acquire, Authorize, RetrySame, RejectDifferentRetry, RevokeApproval, RotateKey, RevokeKey,
  LoseAuthority, ActivatePolicy, TransferAuthority. Each has a faithful trace and a negative control where the trace depends on it.
- **Not represented, and not claimed:** the ApprovalLedger model's `TransferAuthority` has no fencing precondition. The implementation
  requires one (R-10, `FencedAuthority.tla` `RequireFence`), and the replay performs the fence inside the step. The re-registration of a
  retired key (the model allows rotating back to a key that was rotated out) is not replayed: the registry's behaviour there is not verified.
  Multi-holder policy activation and key rotation while a holder runs are not replayed; the model excludes them by its guards.
  The fencing model's `Acquire` guard (`RequireFence`) is enforced by the fence record in the implementation (R-10), and the ApprovalLedger
  model does not carry that guard.
- **Why M2 violates no invariant.** Without `RequireFence` the authority can change hands while the previous holder's lease is still in
  the record as `held`. Writing still requires a writable primary, and a second primary can only be promoted through the record gate, which
  needs the first primary recorded as fenced. So `AtMostOneWritablePrimary` still holds, and `MonotoneApply` holds because the target still
  refuses stale epochs. The defect is in the authority's ordering, which no invariant of this model states. Its control is the trace
  `takeover_before_the_lease_fence_is_refused`: the faithful model refuses `Acquire(n2)` before `FenceEnd`, the mutant allows it, and the
  replay checks the implementation against the faithful model at that step.
- **Residual assumptions (R-10).** (A-FENCER) `RecordFence` is trusted to be written only after the node was physically stopped. The model
  enables it only after `Fence`; the implementation records what the operator's fencer confirms. (A-TOPOLOGY) The set of current primaries
  passed to the gate is the operator's declaration; a primary omitted from it is not checked. A declared node that is not a primary blocks
  the promotion (a safe refusal). (A-GATE) The implementation's gate is a lock with a lease; the model's atomic `Promote` abstracts "check and
  promote under the lock". A crash inside the gate releases the lock only at lease expiry (`TTL`), which the tests exercise.
- **Bounded instances of the R-10 model.** Two nodes with three identifiers, and three nodes with one identifier. Concurrency beyond these
  bounds is not checked by TLC. The implementation's concurrent promotion is tested on a real quorum with two candidates.
- **Traces are sampled walks.** The replays reproduce nine walks through the two-node graph, not every walk. The three-node model has no
  trace replay.
- **The WAL model is one commit.** `MaxLsn = 1`. Multiple commits, and a commit whose standby is lost after the flush, are not modelled.
- **Environment.** The replays ran on macOS with PostgreSQL 16 (Homebrew) and etcd 3.7.4. The multi-host job in CI runs the same suites on the
  runner's PostgreSQL and etcd 3.4 (`multi-host-postgres-ci.yml`); its result is reported with the checklist, not here.
- **Probe timing.** The WAL probes that check "no answer yet" use a 1.5 s observation window. A slow machine can make such a probe disagree,
  which would appear as a divergence and not as a pass.
