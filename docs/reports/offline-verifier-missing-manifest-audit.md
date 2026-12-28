# Offline verifier missing-manifest regression audit

## Scope

PR #731 adds a fifth offline verifier challenge case. It removes only `manifest.json` from the public signed audit bundle fixture and checks that the verifier reports `manifest/manifest_missing`. The runner checks surviving entry bytes and treats an unrelated rejection as an error. The existing four cases remain in the challenge. No production verifier code changes are included.

## Evaluation gate

At head `46f4a1c1b2c7b89c656f9583d0bf6454744709de`, the targeted test file passed locally with the Rust debug verifier built using `cargo build --locked --manifest-path rust/Cargo.toml --bin verify_audit_export_bundle_once`. The command `cd python && python3 -m pytest --noconftest tests/test_signed_audit_export_bundle_demo.py -q` returned 4 passed. The focused run used `--noconftest` because the repository-wide session requires 8 GiB of free temporary disk space. Full CI remains required.

## Risk and limitations

This checks a synthetic fixture and a single missing-file mutation. It does not establish production security, independent replication, or resource-exhaustion resistance.

## Human approval gate

Pending maintainer review. No human approval is asserted.
