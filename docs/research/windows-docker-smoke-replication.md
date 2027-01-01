# Independent replication record: Windows Docker Compose evidence smoke

**Scope:** External replication of the [independent replication protocol](independent-replication.md) on Windows 11 (`x86_64`) using Docker Desktop (`linux/amd64` containers) at the pinned reference revision. This record summarizes the external report and sanitized transcript posted in [issue #598 (`#issuecomment-8270386179`)](https://github.com/AIGovDev/aigov-core/issues/598#issuecomment-8270386179) and [`#issuecomment-8282015353`](https://github.com/AIGovDev/aigov-core/issues/598#issuecomment-8282015353).

## Tested revision and environment

- **Pinned revision:** [`716b4be211631842e0e269fe78f4458953f6f0b4`](https://github.com/AIGovDev/aigov-core/tree/716b4be211631842e0e269fe78f4458953f6f0b4) (detached `HEAD`, verified clean via `git rev-parse HEAD` and `git status --short`)
- **Host OS and shell:** Windows 11 (`x86_64`), MINGW64/MSYS2 GNU bash `5.3.9(1)-release`
- **Container runtime:** Docker Desktop Engine `29.10.2`, Docker Compose `v5.8.1`, `linux/amd64` containers (`postgres:16` plus locally built `aigov-core-aigov-audit` image `ef5d718805c6`)
- **Client tools:** `curl` (msys), Python `3.14.4`
- **Run timestamp:** `2027-01-01T01:43Z`

## Commands, exit codes, and capture scope

The base commands from [independent-replication.md](independent-replication.md) were executed verbatim with two distinct synthetic run IDs (`replication-devin-1798767791` and `replication-devin-b-1798767800`) and the local development credential defined in `docker-compose.yml` for the `local-dev` tenant.

| Step | Exit code | Capture scope |
| --- | ---: | --- |
| `git clone` and `git checkout --detach 716b4be211631842e0e269fe78f4458953f6f0b4` | `0` | Verified on the retained clean checkout; wrapper stdout was not saved to the transcript file |
| `docker compose up --build -d` | `0` | Observed during the session (~9 min local image compile); wrapper stdout was not saved |
| `curl -fsS http://127.0.0.1:8088/health` | `0` | Returned `{"build_revision":"unknown","ok":true}`; observed during the session, not saved in the transcript file |
| Run 1: `bash examples/basic-runtime-client/smoke-runtime.sh` (`replication-devin-1798767791`) | `0` | Standalone stdout was not retained separately; Run 1's ledger record hash (`c340afa64547243fb15b083846524cd7799a7dfa65ba217b9195d41a09589b97`) appears as `evidence_hashes.log_chain[0].prev_hash` in Run 2's export |
| Run 2: `bash examples/basic-runtime-client/smoke-runtime.sh` (`replication-devin-b-1798767800`) | `0` | Full 591-line sanitized verbatim stdout archived in [`#issuecomment-8282015353`](https://github.com/AIGovDev/aigov-core/issues/598#issuecomment-8282015353) (LF-normalized SHA-256 `dd0b1432ca9ea4d6e90129f80049e6f513b97704463fb77a398f5bf146913947`); ended with `Smoke finished successfully.` under `set -euo pipefail` |
| `docker compose down` (and post-session `docker compose down -v`) | `0` | Observed during the session; wrapper stdout was not saved |

## Observed versus expected outcomes (Run 2)

| Check | Expected | Observed |
| --- | --- | --- |
| `GET /health` | `ok: true` | `{"build_revision":"unknown","ok":true}` |
| `POST /evidence` | `ok: true` | `ok: true`, `environment: "dev"`, `policy_version: "v0.5_dev"`, `record_hash: "5df7522dc8eb0192b0057853e99ad56b052afb8e0cfe0cf45fa16bcabd77cf4c"` |
| `GET /compliance-summary/{run}` | Ledger-derived `BLOCKED` verdict | `verdict: "BLOCKED"`, `reason_codes: ["awaiting_risk_review"]`, `satisfied: ["ai_discovery_completed"]`, `missing: []`, `bundle_hash: "09a3412d1b4741fa5dbc7c07aee448488c53cebf8b2406af17d76e943085258b"` |
| `GET /api/export/{run}` | `aigov.audit_export.v1` with matching replay | `schema_version: "aigov.audit_export.v1"`, `replay_ok: true`, `reconstructed_verdict: "BLOCKED"`, `11/11` `trace_verification_plan` findings `PASS` (`plan_digest: "sha256:e5adbb052053f8f78b7318ce253bbf83eb57cda9f8c6c4ddc34d06d7e4d15d9e"`, `determinism_digest: "1da8592609b1d2a78a218170ae88610fc04970731cb08404835cd926db3d336e"`, `events_content_sha256: "ebad04fc6b16a197c9a96379ac35b628316ea08f7073f2d967bb40c802e307ec"`) |
| `GET /verify/{run}` | Valid hash chain | `{"message":"chain valid","ok":true}` |
| Script exit status | `0` | `0` (`Smoke finished successfully.`) |

## Limitations

- Single host OS and container architecture (Windows 11 `x86_64`, `linux/amd64` containers); no second OS or architecture was tested in this run.
- Base Docker Compose smoke only — the optional tampered-versus-intact signed-export verification extension and the separate Linux `x86_64` authorization quickstart were not run.
- `GET /health` reported `build_revision: "unknown"` for the locally compiled image, so `/health` alone does not independently attest the compiled binary's git revision beyond the local detached checkout `716b4be211631842e0e269fe78f4458953f6f0b4`.
- `BLOCKED` is the expected verdict for the incomplete synthetic single-event sequence; this observation corroborates local ledger ingest, verdict derivation, export, and chain verification mechanics only, not real-world execution control or legal compliance.
- Verbatim stdout was retained for Run 2 only; Run 1 stdout and wrapper-command exit-code echoes were observed during the session rather than tee'd into the transcript file (Run 1's record hash is linked via Run 2's `log_chain[0].prev_hash`).

## Related documents

- [Independent replication protocol](independent-replication.md)
- [Public evidence and its limits](public-evidence-index.md)
- [Citation guidance](citation-guide.md)
