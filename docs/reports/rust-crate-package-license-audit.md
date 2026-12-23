# Rust crate package license audit

## Scope

`rust/LICENSE` is a byte-for-byte copy of the repository-root `LICENSE` for inclusion in the `aigov_audit` crate package. The existing `AGPL-3.0-only` declaration, manifest, dependencies, and runtime are unchanged.

## Evaluation gate

On staging revision `98c2a6b82c311d2ea4bcc696afc8925075bab656`, Cargo 1.94.0 did not list `LICENSE` in the baseline package. With the copied file, `cargo package --offline --locked --allow-dirty --list --manifest-path rust/Cargo.toml` included `LICENSE`. Both committed files resolve to the same Git blob. This verifies package file selection only; a full package build and registry publication were not performed.

## Human approval gate

Maintainer review pending. Confirm the license copies match and the diff is confined to the copied license and this report. Revert the patch to restore the previous package file list.
