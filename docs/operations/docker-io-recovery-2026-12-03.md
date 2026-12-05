# T09: Docker I/O recovery (diagnosis and non-destructive procedure)

Date: 2026-12-03. Host: macOS, Docker Desktop (app version not read) with Docker Engine 29.6.2 in its Linux VM. Status: **diagnosed; recovery blocked on owner authorization for a Docker Desktop restart.** Nothing was restarted, pruned, removed or reset in this pass.

## Observed state (read-only)

| Check | Result |
|---|---|
| Docker Desktop VM (`com.docker.virtualization`) | Running for about 4 days without a restart |
| `docker info` (CLI, 10 s timeout) | Hangs (exit 124) |
| Raw API socket `docker.raw.sock`: `/_ping`, `/version`, `/containers/json`, `/volumes`, `/images/json` | Answer (HTTP 200) |
| Image list (`/images/json`) and `system/df` | Fail: `input/output error` reading the containerd blob `sha256:3a4264520e12…` |
| Backend `/time` in the Docker log | Times out every 5.5 minutes since 2026-12-03 12:05Z (`backend /time request timed out`) |
| VM kernel log (vda1, ext4) | `error count since last fsck: 1`; `initial error ... ext4_journal_check_start:84` at 2026-12-02 15:07Z |
| Containerd content store | `blob ... expected at .../blobs/sha256/...: open ...: input/output error` (several blobs) |
| Host volume `/` | 12 GB free of 460 GB (59% used); Docker VM disk `Docker.raw` is 460 GB logical, about 9.7 GB on the host |

Interpretation: the daemon is partly alive (API reads work) but the VM's ext4 journal reported an error, and the containerd content store cannot read at least one blob. This is a storage fault inside the VM, consistent with an I/O error on the virtual disk. The cause (for example a host disk that was full during a write, which the host reached at times in the last week) is **not proven**.

## Inventory (Docker API, read-only)

| Item | Count / detail | State |
|---|---|---|
| Containers | 2, both **Exited (255), three weeks ago**: `aigov-dgo2027-postgres` (volume mounted at `/var/lib/postgresql/data`), `aigov-restore` (volume mounted at `/var/lib/postgresql`) | No running workload. Exit 255 is not explained by the logs read here |
| Named volumes | 77 in the API listing, 74 anonymous; one named project volume `aigov-int-649f65-ledger` | Not inspected further (no mount into a running container) |
| Images | 1 (`/images/json`, the listing itself fails on a blob) | The image of `aigov-restore` (`sha256:3a4264520e12…`) is the unreadable blob |

Data at risk: the two PostgreSQL data volumes (`44b25b81a10c…`, `9d9a0a138f81…`). Both must be treated as the only copy of their data until a logical backup exists.

## Non-destructive recovery procedure (for owner approval)

Steps 1 to 3 change nothing; steps 4 to 6 need explicit authorization.

1. **Free host space first (about 25 GB needed).** A copy of `Docker.raw` needs about 10 GB; the host has 12 GB free, which is not enough headroom. Move other data to an external disk, or confirm an external disk with at least 20 GB free.
2. **Back up the Docker VM disk while Docker is stopped.** Quit Docker Desktop, then copy `~/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw` to the external disk and record its SHA-256. This is the rollback point.
3. **Back up the two PostgreSQL data volumes logically** (`pg_dump` from a temporary container that mounts each volume read-only), then verify the dump restores into an empty database. This needs a running container, so it is in step 4's authorization scope.
4. **Restart Docker Desktop once** (Quit, then Start from the Applications folder). The VM boots, the ext4 journal is replayed, and the backend restarts. Success criteria: `docker info` returns within 30 s; `/images/json` lists the image without `input/output error`; the kernel log shows no new ext4 error.
5. **Only if an I/O error persists after step 4:** re-pull the affected image from its registry (additive; it does not remove the other blob), and run `fsck` on the VM disk from the Docker Desktop troubleshooting tools. Both need authorization.
6. **Starting the exited containers** (`aigov-dgo2027-postgres`, `aigov-restore`) is a workload change and needs a separate authorization.

Do **not** run, in this incident:
- `docker system prune`, `docker volume rm`, `docker container rm`: destroys data that is not backed up.
- Docker Desktop "Reset to factory defaults" or "Clean / Purge data": deletes every volume and image.
- Deleting or replacing `Docker.raw` without step 2.

## Blocker and owner action

- **Owner action 1:** authorize step 1 (host space: move about 20 GB, or provide an external disk) and step 2 (Docker stop and copy).
- **Owner action 2:** authorize step 3 (logical backup, which starts a temporary container) and step 4 (one Docker Desktop restart).
- **Owner action 3 (only if needed):** authorize step 5 (re-pull and fsck) and step 6 (container start), or decide to abandon the two exited containers.
- **Cost:** no paid infrastructure. Time: about 1 to 2 hours including backups. Disk: external drive or 20 GB of host space.

Until these are approved, the consequences are: no local container tests (CI covers them on GitHub-hosted runners), and the staging image cannot be pulled to this host (see T14).

## Non-destructive preparation (2026-12-05)

Done without restarting Docker, without pruning and without changing volumes.
- Free space on the root volume: 8.2 GiB (the procedure needs about 20 GB free for the backups). Not met; the owner must free space or name an external disk.
- Backup destination: an option is the existing off-site path recorded in the project's backup notes (rclone to Google Drive). Using it needs owner approval.
- Restart-safety: the steps 1 to 6 above stay unchanged; step 3 (the restart) is the only step that stops containers.
- Rollback: restore the verified backup of `Docker.raw` and of the two PostgreSQL volumes; verify checksums before the restart.
- Acceptance: `docker info` answers after the restart; the two PostgreSQL volumes read back with the recorded checksums; the test suite that uses containers passes (T10 command set).

Status: T09 stays blocked until the owner approves the maintenance procedure and the space is available.
