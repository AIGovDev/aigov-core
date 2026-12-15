# Correction to the 2026-11-30 formal results

The first FencedAuthority run in this pass reported "no error" for the procedure model. That result was **vacuous**. The model's
`OldHolderFenced` precondition treated the initial epoch 0 as a held epoch, so no node could ever acquire authority. The state space
contained no issuance, no second acquisition, and no promotion, and the invariants held trivially.

Found by reachability probes (`reachability/`): each step of the procedure was unreachable before the fix.

Fix: `OldHolderFenced` now applies only when a holder exists (`authEpoch > 0`).

After the fix, every step is reachable (all four probes report a violation of a "never" property, which means the state is reached), the
procedure model explores 2,783 distinct states to depth 21 with no error, the negative control (promotion without the fence precondition)
violates `AtMostOneWritablePrimary`, and both mutants are detected:
- M1 (no epoch guard on target writes) violates `MonotoneApply`;
- M2 (fencing ignored in `Writable`) violates `AtMostOneWritablePrimary`.

The approval-ledger model from PR #537 was also probed. Consumption is reachable (`reachability/ApprovalLedger-NeverConsumed.log`), so its
"no error" result (15,680 distinct states, repository configuration) is not vacuous.

Logs in this directory are from the corrected models only.
