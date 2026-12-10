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
- GitHub's `security` workflow passed on the lockfile update.
- The `20261210T120000Z` Debian security index was checked for the fixed libc and util-linux package versions. The final image scan and two-run reproducibility checks are running on the snapshot update.

## Evaluation gate

The targeted `serde_json` advisories are no longer reported. The runtime snapshot now contains the Debian fixes identified by Trivy; final image scan and reproducibility results are pending. The Docker Compose quickstart demo was not run locally because Docker is unavailable.

## Human approval gate

Normal pull-request review is still required before merge. No automatic merge is authorized by this report.
