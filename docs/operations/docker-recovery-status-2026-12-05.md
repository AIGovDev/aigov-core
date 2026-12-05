# T09: Docker recovery status (2026-12-05, read-only)

Nothing was restarted, pruned or changed. Earlier procedure: `docker-io-recovery-2026-12-03.md`.

| Check | Result |
|---|---|
| Docker socket `/_ping` | 200 OK |
| Docker socket `/version` | Engine 29.6.2, linux/arm64 |
| Host disk `/` | 4.4 GiB free of 460 GiB (80% used); the recovery needs about 25 GB free |
| Docker VM image `Docker.raw` | 460 GB logical; 9.7 GB on the host |
| Session scratch (this workspace) | 11.8 GiB, of which the authorized RC sets are about 0.6 GB |

Unique data that must be preserved (not deleted by any cleanup here): the two PostgreSQL data volumes of the exited containers `aigov-dgo2027-postgres` and `aigov-restore`, the named volume `aigov-int-649f65-ledger`, and any other volume not verified as this session's.

## Non-destructive preparation done
- Procedure reviewed against the current state (steps 1 to 6 in the earlier document).
- Space requirement stated: about 25 GB free before step 2.
- Owner decisions consolidated in `owner-approval-request-2026-12-05.md` section C.

## Still required before T09 can close
- Free space or an external disk (about 25 GB).
- Approval for the Docker Desktop stop, copy, restart and fsck steps.
- Successful post-restart health: `docker info` answers within 30 s, `/images/json` lists the image of `aigov-restore`, the two PostgreSQL volumes read back with recorded checksums, and the container test set (T10) passes.
