# Fencing and authority transfer: invariants, linearization points, and trust boundaries

Status: describes what is implemented and tested in PR #553 at the head of this commit. It is not a formal proof. Each invariant
names the test that exercises it. Where an invariant does not hold, the section says so.

## Components

| Component | Role | Trust |
|---|---|---|
| etcd quorum (three members) | Holds the authority: the leader key, created in a lease. Its `create_revision` is the fencing epoch. | Trusted for linearizable reads and atomic transactions while a majority is up. Nothing else. |
| Core (`rust/src/fencing.rs`, `execution_authorization.rs`, `aigov_api.rs`) | Acquires the authority, keeps its lease alive, reads the authority before recording and before signing, and binds the epoch into the signed payload. | Holds its own signing key. Trusts etcd. Does not trust its own lease after the TTL. |
| PostgreSQL ledger | Records events and single-use approval consumptions. Its durability is enforced by the guard (`verify_durability`) and the acknowledgement barrier (`confirm_standby_flush`). | Not trusted for authority. A divergent or stale database cannot decide who holds the authority. |
| Executor (`python/aigov_py/fencing_authority.py`, `authorization_accepted`) | Accepts an authorization only if the signature verifies with the pinned key, the epoch is present, and the epoch equals the current authority. | Trusted to read etcd. Its own check is not atomic with the external side effect. See "Boundary" below. |
| Target (`python/aigov_py/fenced_target.py`) | Performs the consequential mutation. For a target it controls, the epoch check, the single-use record, and the mutation run in one transaction. | The enforcement point for external side effects. Only as strong as the target's own transactions. |

## Invariants

**I1. At most one holder of the authority at any time.** Acquisition is one transaction that succeeds only when the leader key does not exist.
Tests: `test_one_leader_and_epochs_increase_across_leaderships`, `test_concurrent_promotion_has_exactly_one_winner`,
`test_concurrent_promotion_has_exactly_one_authority`.

**I2. Epochs strictly increase across leaderships.** The epoch is the leader key's create revision. etcd revisions only increase.
Tests: `test_one_leader_and_epochs_increase_across_leaderships`, `test_authority_transfer_makes_the_old_epoch_stale_and_replays_are_refused`.

**I3. Fail closed on loss of authority.** A Core refuses to record or sign a consequential call unless the quorum confirms that it holds the
current epoch, and its lease is not older than its TTL since the last successful keepalive. Any failure to read the quorum is a refusal.
Tests: `test_quorum_loss_stops_issuance_and_recovery_needs_a_new_authority`, `test_a_former_holder_cannot_issue_after_the_transfer`,
`test_quorum_loss_fails_closed_for_every_action`.

**I4. Recovery resumes only with the quorum's confirmation.** After a quorum outage the Core may issue again only if the quorum still
confirms its epoch and holder. Any authorization issued then carries the epoch the quorum holds at that moment.
Test: `test_quorum_loss_stops_issuance_and_recovery_needs_a_new_authority` (asserts the invariant, not a fixed outcome).

**I5. The epoch is covered by the signature.** `fencing_epoch` is part of the canonical signed payload. Authorizations without an epoch keep
their exact signed bytes, so historical signatures still verify.
Tests: `test_issued_authorization_carries_the_current_epoch_and_the_executor_accepts_it`, `verify_signature_only` (history).

**I6. The executor accepts only the current epoch.** An authorization with an epoch below the current one, or without an epoch, is refused.
A quorum that cannot answer makes the executor raise. Test: `test_authority_transfer_makes_the_old_epoch_stale_and_replays_are_refused`.

**I7. A stale epoch never writes to a fenced target.** For a target that performs the epoch check in the same transaction as the mutation,
a write below the accepted epoch is refused and nothing is written. Tests: `test_fenced_target_dpv.py` (11 tests), including the authority
change between validation and execution.

**I8. Single use.** A replayed authorization for a fenced target returns the recorded outcome and applies nothing. The same authorization id
with a different payload is refused. Test: `test_replay_of_the_same_authorization_applies_once_and_a_changed_payload_is_refused`.

**I9. Duplicate disclosure is gated.** A retry discloses a stored authorization only while its epoch is current. Test: covered by the
duplicate path in `test_fencing_core_dpv.py` and the replay tests above.

**I10. Acknowledged writes survive promotion.** A candidate is promoted only if it has received every WAL position the primary acknowledged.
Test: `test_full_failover_fence_promote_reconnect_and_rejoin` (eligibility check), together with the durability barrier in
`test_pg_durability_dpv.py`.

**I11. No two writable primaries after a completed failover.** The former primary is fenced before promotion, and it is rejoined only as a
standby that streams the promoted timeline (checked live). Tests: `test_repeated_failover_cycles_keep_one_writable_authority_each_time`,
`test_a_failed_rejoin_leaves_the_former_primary_stopped_and_unwritable`.

**I12. A divergent former primary is never served as it is.** Divergence is detected from the timeline, read after the promoted server's
end-of-recovery checkpoint. A rewind that fails leaves the node stopped. Tests: the rejoin tests above.

## Linearization points

- **Authority acquisition:** the etcd transaction that creates the leader key. Its revision is the epoch.
- **Authority check at issuance:** a linearizable read of the leader key, taken before the record is appended and again before signing
  (`epoch_for_issuance`).
- **Target write:** the row lock on the resource's epoch row, inside the transaction that also applies the mutation.
- **Promotion:** the `pg_ctl promote` completion, followed by the end-of-recovery checkpoint that records the new timeline.

## Trust boundaries and what is not enforced

**Boundary (executor).** The executor's epoch check and the external side effect are two steps. A change of authority between them is not
prevented by this system for an external target that cannot check the epoch atomically. The fenced target (`fenced_target.py`) closes this
for targets that the system controls. For any other target, strict mode refuses execution: `execute(..., strict=True)` raises `Unfenced` for a
target whose capability is not atomic fencing. No claim of universal TOCTOU prevention is made for arbitrary third-party APIs.

**Ambiguous outcome.** A target write whose outcome is unknown (`TargetUnavailable`) may have been applied. The retry with the same
authorization id is idempotent (I8).

**Clock.** Authorization expiry uses the database clock for issuance and the executor's clock for the expiry check. The lease TTL uses
etcd's clock for the quorum and the Core's monotonic clock for local expiry. These are separate and are not synchronized.

**Quorum size.** The reference deployment is three members on one host. It tolerates one member failure. It does not protect against the loss
of the host. Independent-host validation has not been performed.

**Infrastructure fencing.** The old primary is fenced by revoking its authority, not by powering it off or cutting its network. A stale
primary that still runs and still has its synchronous requirement can accept writes to its own database; the authority and the target are the
checks that stop it from producing an authorization that an executor accepts, or a write that a fenced target applies. Stopping the node
(STONITH) is not implemented.

**Durability.** The acknowledgement barrier makes a disclosed authorization depend on a synchronous standby having the WAL position. It does
not make zero-data-loss HA a claim: that also needs the promotion candidate to be the one that acknowledged the WAL, which the eligibility check
enforces only for the candidates it is given.

## Open items

- Infrastructure fencing (STONITH) of the former primary.
- Independent-host validation of the quorum and of the database hosts.
- Formal model (TLA+ or equivalent) of I1 to I12. The invariants above are the list to model.
- Hardening of the Python reference executor into a deployable service.
