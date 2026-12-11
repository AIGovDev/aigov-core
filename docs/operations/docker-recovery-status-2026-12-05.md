# T09: Docker recovery status (2026-12-05, read-only)

Nothing was restarted, pruned or changed. Earlier procedure: `docker-io-recovery-2026-12-03.md`.

| Check | Result |
|---|---|
| Docker socket `/_ping` | 200 OK |
| Docker socket `/version` | Engine 29.6.2, linux/arm64 |
| Host disk `/` | 4.3 GiB free of 460 GiB (80% used, falling from 8.2 GiB earlier today); the recovery needs about 25 GB free |
| Docker VM image `Docker.raw` | 460.4 GiB logical; **9.7 GiB allocated** (`du`), which is the number that matters for a copy |
| Session scratch (this workspace) | 11.8 GiB, of which the authorized RC sets are about 0.6 GB |

Unique data that must be preserved (not deleted by any cleanup here): the two PostgreSQL data volumes of the exited containers `aigov-dgo2027-postgres` and `aigov-restore`, the named volume `aigov-int-649f65-ledger`, and any other volume not verified as this session's.

## Non-destructive preparation done
- Procedure reviewed against the current state (steps 1 to 6 in the earlier document).
- Space requirement stated: about 25 GB free before step 2.
- Owner actions for each blocked item are listed in `docs/release/final-acceptance-matrix-2026-12-05.md`. No separate approval record exists.

## Still required before T09 can close
- Free space or an external disk (about 25 GB).
- Approval for the Docker Desktop stop, copy, restart and fsck steps.
- Successful post-restart health: `docker info` answers within 30 s, `/images/json` lists the image of `aigov-restore`, the two PostgreSQL volumes read back with recorded checksums, and the container test set (T10) passes.

## Continued space loss (2026-12-05, read-only)
- Largest workspace items: `kc` 1.08 GiB, `graphs` 0.51, `isoseq` 0.40, `pr553` 0.36, `pgdata` 0.36 (used by a running PostgreSQL, not removable), `venv311` 0.31. The authorised RC sets are about 0.6 GiB. Nothing was deleted.
- The drop from 8.2 to 4.3 GiB was not traced to one item. Next: a read-only `du` of the Docker data directory and `~/Library` caches. Other sessions' data is not touched.
- Safe next step (needs owner approval): free about 25 GB on an external disk, then the procedure in `docker-io-recovery-2026-12-03.md`.
