# `serde_json` RustSec remediation — 2026-12-10

## Summary

Updated the Rust lockfiles from `serde_json 1.0.154` to `1.0.157` after the RustSec audit identified three advisories affecting the locked version. The patched version resolves those findings.

## Scope and impact

- Updated `rust/Cargo.lock`, the lockfile scanned by the repository's `cargo-audit` workflow.
- Updated the adapter, downstream-consumer, and minimal-project Rust lockfiles to keep their resolved `serde_json` version aligned.
- No Rust source, dependency declarations, evidence format, API, or runtime behavior changed.

## Validation

- `cargo check --locked --workspace` passed in `rust/`.
- `cargo audit` passed with no vulnerabilities reported. It emitted five existing allowed warnings for an unmaintained `chrono` release and yanked crate versions.
- GitHub's `security` workflow passed, including Trivy dependency scanning, `cargo-audit`, and the aggregate `security-gate`.

## Evaluation gate

The targeted `serde_json` advisories are no longer reported. The Docker Compose quickstart demo was not run because Docker is unavailable in the local environment; the lockfile remediation does not change that demo.

## Human approval gate

Normal pull-request review is still required before merge. No automatic merge is authorized by this report.
