# Policy revision history: threat model and assumptions

Status: review of the append-only PostgreSQL history (`policy_revision_history`, migration 0012) and the
historical verification command. Scope: what the database enforces, what it does not, and what Phase 3 must add.

## What is enforced

- **Append-only at the statement level.** A `BEFORE UPDATE OR DELETE` trigger refuses row changes. Verified by
  `policy_history_pg::the_history_is_append_only` (local PostgreSQL 16.14, synchronous standby).
- **One acceptance per revision.** Primary key `(policy_id, revision)`. Duplicate inserts do nothing (`on conflict do nothing`).
- **Atomic with the anchor advance.** The history row and the anchor update commit in one transaction, so a revision is
  never accepted without its history row, and a rolled-back advance leaves no history row.
- **Replay and rollback of the anchor are refused** by the anchor logic (`policy_anchor` tests: rollback refused across
  restart; concurrent activations never regress the anchor; a restored older snapshot is brought forward from the anchor).
- **Historical answers do not depend on signer claims.** Key validity and expiry are judged at the recorded acceptance time.

## Threat model

| Actor | Capability | Effect on historical evidence | Control here | Residual |
|---|---|---|---|---|
| Application user | submits bundles, calls the API | can request a revision | anchor logic; signatures; tenant binding | none beyond the anchor rules |
| Database owner / superuser | `ALTER TABLE ... DISABLE TRIGGER`, `DELETE`, `UPDATE`, rewrite data | can rewrite history or the acceptance time | none cryptographic | **not prevented** |
| Database owner | changes the server clock or `now()` source | can shift acceptance times | none | **not prevented** |
| Operator | replaces the trust registry | can change which keys are trusted | sidecar state detects rollback of the tool's own writes | an operator who replaces both files is not detected |
| Operator | swaps an archived registry snapshot | historical answer uses the wrong keys | the report carries the snapshot's SHA-256 | the snapshot must be archived independently |
| Network attacker | replays an old bundle | refused: digest and anchor | digest binding; anchor rollback refusal | none |
| Signer | backdates the envelope creation time | no effect on historical validity | acceptance time from the database | none |
| Signer with a revoked key | signs after revocation | refused: acceptance after revocation | acceptance time | none |

## Assumptions the design relies on

1. The database administrator is not adversarial toward the history. This is an assumption, not a guarantee.
2. The database clock is correct and monotonic for `now()` within a transaction.
3. The PostgreSQL synchronous standby (`synchronous_standby_names`) acknowledges commits, so an acknowledged acceptance
   survives a primary failure. The ledger refuses to run without it (`DurabilityUnverified`).
4. The registry snapshot used for a historical check is the one that applied at the acceptance time, and it is archived.

## Limitations requiring Phase 3

The database cannot prove its own history to a third party. Phase 3 must add independently anchored checkpoints:

- A periodic checkpoint of `(policy_id, revision, digest, accepted_at, trust_registry_sha256)` signed by an offline key,
  published outside the database (or time-stamped by an RFC 3161 authority), so that a later rewrite is detectable.
- A hash chain over the checkpoints, verifiable without database access.
- Registry history as signed, hash-chained snapshots, so the trust state at a time is reconstructed from evidence, not
  from an archive the operator controls.
- An external verifier that replays the historical check from the checkpoint and the archived snapshot alone.

Until then, the historical answer is as trustworthy as the database and the archived registry snapshot, and the report
says so.
