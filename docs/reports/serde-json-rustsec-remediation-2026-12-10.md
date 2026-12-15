# `serde_json` RustSec remediation — 2026-12-10

## Summary

Updated the Rust lockfiles from `serde_json 1.0.154` to `1.0.157` after the RustSec audit identified three advisories affecting the locked version. The patched version resolves those findings.

## Scope and impact

- Updated `rust/Cargo.lock`, the lockfile scanned by the repository's `cargo-audit` workflow.
- Updated the adapter, downstream-consumer, and minimal-project Rust lockfiles to keep their resolved `serde_json` version aligned.
- Advanced the reproducible Debian runtime snapshot in `Dockerfile` from `20261202T000000Z` to `20261209T000000Z` after the container scan found fixed HIGH findings in Debian's libc and util-linux packages. `20261209T000000Z` is the earliest tested snapshot containing the fixed package versions.
- Documented the snapshot package versions in `docs/operations/container-reproducibility.md`.
- No Rust source, dependency declarations, evidence format, or API changed.

## Validation

- `cargo check --locked --workspace` passed in `rust/`.
- `cargo audit` passed with no vulnerabilities reported. It emitted five existing allowed warnings for an unmaintained `chrono` release and yanked crate versions.
- GitHub's `security` and `compliance` workflows passed on commit `8f66b391`.
- `container-runtime` and `container-gate` passed on `8f66b391`; the runtime image scan reported no blocking HIGH or CRITICAL findings, and container runtime tests passed.
- The two-run reproducibility workflow passed on `8f66b391`.
- The `20261209T000000Z` Debian security index was checked for the fixed libc and util-linux package versions.

## Docker Compose quickstart

- `docker-compose.yml` now builds from the root `Dockerfile` (`context: .`), the image that carries the refreshed snapshot. Before this change it built `rust/Dockerfile`, which has no pinned snapshot, so the scan did not cover the image the quickstart ran.
- `rust/Dockerfile` is not changed in this PR. It is still used by the staging deployment documentation and by `examples/docker-compose-local-demo`; that is a separate decision.
- Local verification (macOS, Docker Compose v5.3.1):
  - `docker compose config`: passed.
  - Before the Compose port fix, `docker compose up --build -d` built the image but `db` could not start because host port `127.0.0.1:5432` was occupied by a native PostgreSQL server. That server was not stopped. The Compose file now keeps PostgreSQL on the internal Compose network, so this host-port collision is removed. The exact README sequence was not rerun after this fix in the current environment because Docker is unavailable here.
  - Variant, not the README command: the same `docker-compose.yml` plus an override file outside the repository that publishes `db` on `127.0.0.1:55433`. The service image built from the root `Dockerfile`; `GET /health` returned `{"ok":true}`; `examples/basic-runtime-client/smoke-runtime.sh` (with `AIGOV_AUDIT_BASE_URL=http://127.0.0.1:8088`, `AIGOV_API_KEY=test-key`) exited 0 with verdict `BLOCKED`, `chain valid`; 10 migrations are recorded in `_sqlx_migrations`; `docker compose down` ran and removed the project containers.
  - `/health` reports `build_revision: "unknown"` for a plain `docker compose up --build`, because the Compose file does not pass `AIGOV_BUILD_REVISION`.
  - Trivy 0.74.0 on the Compose-built image (`--severity CRITICAL,HIGH --ignore-unfixed --exit-code 1`): 0 findings, exit 0. CI uses Trivy 0.69.3 with the same thresholds; that run is the CI evidence.
  - pytest is not installed locally; the container tests were not run here.

## Evaluation gate

The targeted `serde_json` advisories are no longer reported. Trivy and the reproducibility comparison passed with the refreshed runtime snapshot. The README's exact Compose sequence passed the health and smoke checks in the earlier override-file variant. The committed Compose configuration now removes the host-port conflict, but the exact README sequence was not rerun after that change in the current environment because Docker is unavailable here.

## Human approval gate

Normal pull-request review is still required before merge. No automatic merge is authorized by this report.
