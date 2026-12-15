# Issue #501: evidence map for the owner's closure review

Status: **issue #501 remains open.** Closing it is an owner decision and was not performed. This document maps each residual risk in the issue to the code and tests in the tree at `staging` (`ce93a5e8`) and to the decision that is still open. It does not claim that any risk is closed unless the table says so.

## Acceptance criteria named in the issue

| Criterion in #501 | Evidence in the tree | Status |
|---|---|---|
| Multi-instance concurrency test on a shared store | `rust/tests/policy_anchor_pg.rs::concurrent_activations_never_regress_the_anchor` (PostgreSQL, ignored by default; run against a disposable server) | Present. Run on the isolated server in the #537 workstream (18 passed, including this test). |
| Rollback test across two volumes or hosts | `rust/tests/two_volume_rollback_pg.rs::rollback_across_two_volumes_is_refused_and_recovers_from_the_anchor` (two macOS disk images attached by `scripts/two_volume_rollback.sh`) | Present. Passed on two distinct devices in this workstream. |

## Residual risks

| # | Risk in the issue | What the tree does now | What remains open |
|---|---|---|---|
| 1 | The record is not authenticated; lowering it allows redeploying an older signed bundle | With the PostgreSQL anchor, the accepted revision is the database row, so lowering the filesystem record alone is refused (`malicious_older_record_with_a_recomputed_tag_is_refused`; `rust/src/policy_anchor.rs` module notes). The filesystem record has an integrity tag (`rust/src/policy_watermark.rs`), which is documented as **not authentication**. | A database administrator who can rewrite the row is an explicit residual risk in `policy_anchor.rs`. Owner decision: who may write the anchor, and whether the record needs a key outside the ledger volume. |
| 2 | Empty-ledger reset: a missing record with an empty ledger is accepted as a first start | A missing record with a non-empty ledger is refused (`scripts/staging_policy_verify.py`, scenario `anchor.fresh_database_with_data_refused`, passed). A first start is admitted only after an explicit bootstrap (`first_start_window_admits_nothing_until_an_explicit_bootstrap`). | Whether an empty-ledger first start is acceptable in production, and whether it must be an explicit logged operator action. Owner decision. |
| 3 | No replication: rollback protection does not hold across replicas on separate volumes | The shared PostgreSQL anchor serializes decisions across hosts with a transaction-scoped advisory lock (`policy_anchor.rs`). Covered by `concurrent_activations_never_regress_the_anchor` and the two-volume test. | None for the mechanism. The multi-host deployment is not validated on separate machines (see checklist T13). |
| 4 | No shared store: no PostgreSQL row lock or table is used for the record | Implemented: migration `rust/migrations/0003_policy_revision_anchor.sql`. | None for the mechanism. |
| 5 | No replay protection for a valid, unexpired bundle at the same revision beyond content identity | **Not addressed.** The anchor compares revision and digest. Re-presenting the same content at the same revision is accepted by design, because the digest is identical. | Owner decision: whether same-revision replay of a still-valid bundle is a risk to accept, or whether a nonce or expiry rule is required. No code was added without that decision. |

## Decisions the issue requires before multi-instance or production use

1. Authoritative store for the revision: PostgreSQL row (implemented as the anchor) or an external signed or MAC'd store. **Owner decision.** The code implements the PostgreSQL option.
2. Whether the record is authenticated, and who holds the key. **Owner decision.** Not implemented.
3. Whether an empty-ledger first start is acceptable in production. **Owner decision.**
4. Backup and restore rules for the record alongside the ledger volume, and who may reset it. **Owner decision.** Not documented in this repository beyond the runbook's anchor-insert procedure (`docs/security/timestamp-and-key-rotation-runbook.md` does not cover the policy anchor; see the "Bootstrap and migration" notes in `rust/src/policy_anchor.rs`).
5. Residual risk 5 (same-revision replay). **Owner decision.**

## What closing #501 requires that this repository cannot do

- The owner's decision on items 1–5 above, recorded in the issue.
- The owner's explicit approval to close the issue. Not requested or performed.
