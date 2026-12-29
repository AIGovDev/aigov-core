# Offline verifier missing-manifest regression audit

## Scope

PR #731 adds a fifth offline verifier challenge case. It removes only `manifest.json` from the public signed audit bundle fixture. The runner checks surviving entry bytes and requires `manifest/manifest_missing` with `overall_status: incomplete_manifest`. An unrelated rejection is treated as an error. No production verifier code changes are included.

## Evaluation gate

At head `46f4a1c1b2c7b89c656f9583d0bf6454744709de`, the targeted test file returned 4 passed with the Rust debug verifier and `--noconftest`. That run predates the additional status checks carried from #732. The updated head requires CI verification. The repository-wide session requires 8 GiB of free temporary disk space.

The additional status checks were exercised locally with synthetic ZIP data and a mocked verifier for matching and mismatched statuses. Python syntax compilation passed. The full pytest suite and native verifier were not run for this update in the editing environment.

## Risk and limitations

This checks a synthetic fixture and a single missing-file mutation. It does not establish production security, independent replication, or resource-exhaustion resistance.

## Human approval gate

Pending maintainer review. No human approval is asserted.
