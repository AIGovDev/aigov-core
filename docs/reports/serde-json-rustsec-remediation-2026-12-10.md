# `serde_json` RustSec remediation — 2026-12-10

## Summary

Updated the Rust lockfiles from `serde_json 1.0.154` to `1.0.157` after the RustSec audit identified three advisories affecting the locked version. The patched version resolves those findings.

## Scope and impact

- Updated `rust/Cargo.lock`, the lockfile scanned by the repository's `cargo-audit` workflow.
- Updated the adapter, downstream-consumer, and minimal-project Rust lockfiles to keep their resolved `serde_json` version aligned.
- Advanced the reproducible Debian runtime snapshot in `Dockerfile` from `20261202T000000Z` to `20261210T120000Z` after the container scan found fixed HIGH findings in Debian's libc and util-linux packages.
- Documented the snapshot package versions in `docs/operations/container-reproducibility.md`.
- No Rust source, dependency declarations, evidence format, or API changed.

## Validation

- `cargo check --locked --workspace` passed in `rust/`.
- `cargo audit` passed with no vulnerabilities reported. It emitted five existing allowed warnings for an unmaintained `chrono` release and yanked crate versions.
- GitHub's `security` and `compliance` workflows passed on commit `8f66b391`.
- `container-runtime` and `container-gate` passed on `8f66b391`; the runtime image scan reported no blocking HIGH or CRITICAL findings, and container runtime tests passed.
- The two-run reproducibility workflow passed on `8f66b391`.
- The `20261210T120000Z` Debian security index was checked for the fixed libc and util-linux package versions.

## Evaluation gate

The targeted `serde_json` advisories are no longer reported. Trivy and the reproducibility comparison passed with the refreshed runtime snapshot. The Docker Compose quickstart was not run manually in the local environment.

## Human approval gate

Normal pull-request review is still required before merge. No automatic merge is authorized by this report.
