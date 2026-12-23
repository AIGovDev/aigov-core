# Ledger checkpoint anchoring: threat model (Phase 3, step 2)

Status: mechanism implemented and tested locally. **Independent anchoring is not yet validated.** The witness in this
repository is a local file, which is a prototype and not an independent witness. Independence is claimed only after a
witness is deployed under a separate administrator and credentials, and that deployment is validated.

## Mechanism

- A checkpoint (`docs/security/CRYPTO_TRUST_FORMAT.md`, purpose `ledger_checkpoint`) commits to a ledger's record count and
  chain head.
- A witness signs an anchor per checkpoint (purpose `ledger_anchor`, domain `aigov.ledger_anchor.v1`). The anchor records
  the checkpoint digest, the record count, the chain head, the previous anchor digest, and the witness time.
- The witness key is a separate key from the operator's checkpoint key. The operator's key cannot sign anchors.
- The witness log is append-only. Each entry must extend the log's end exactly.

## What the verifier detects

| Threat | Detection |
|---|---|
| Ledger truncated under an intact checkpoint chain | the ledger holds fewer records than an anchored count |
| Ledger and checkpoints rolled back together (simultaneous rollback) | the anchored checkpoint is no longer in the presented chain, so the rollback is refused |
| Rewrite of an anchored head, re-linked so the chain is internally valid | the ledger no longer carries the anchored head at the anchored position |
| Tampered anchor | signature or payload digest refused |
| Anchor replay or reordering | anchor sequence and previous-anchor link |
| Operator forging an anchor | refused: the operator key is not scoped to `ledger_anchor` |
| Witness key not valid at the verifier key time | refused (`key_not_yet_active`, `key_expired`, `key_revoked`) |
| Witness log truncated, rolled back or forked after a verifier saw it | `check_witness_log_extends` |
| Non-canonical witness inputs (lowercase Z, offsets, fractions, leap seconds, spaces in identifiers) | refused |

## Trust assumptions

1. **The witness log is outside the administrator's control.** This is the assumption that makes anchoring independent.
   If the same administrator can write the witness log and the ledger, the anchor adds no protection beyond the
   checkpoint. The code cannot enforce this; a deployment must.
2. The witness signing key is held where the ledger administrator cannot use it.
3. The verifier obtains its key time from a trusted source, never from the anchor's own `witnessed_at_utc`.
4. A verifier stores the last anchor digest it accepted (or the log length and head) and runs `check_witness_log_extends`
   against it. A verifier that never stores anything cannot detect a witness log that was rolled back before its first
   visit.

## Limitations (residual risks)

- A witness that is not independent gives no protection. This is the largest residual risk and is not closed here.
- Anchoring detects rollback relative to a state the witness has seen. It cannot prove that the first anchored state was
  honest.
- The witness log is written by one process. Concurrent writers are not serialised across hosts; the append path uses
  `sync_data` and an exact-extension check, but it is not a distributed lock.
- Availability: if the witness is unreachable, anchors are not produced. This is a liveness issue, not a safety one.
- No external time source is verified. The witness time is a claim the witness makes; its signature binds it to the witness
  key, not to a clock.

## Not yet in this step

- A deployed, separately administered witness and its validation.
- Python reference parity for anchors (the purpose and domain are in the shared registry; the anchor format is Rust-only).
- Shared vectors for anchors.
