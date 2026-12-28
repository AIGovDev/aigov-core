# Offline verifier missing-manifest follow-up audit

## Scope

PR #732 extends the regression case from #731. The synthetic bundle loses only `manifest.json`, with surviving entry bytes checked. The verifier must return the `manifest/manifest_missing` failure and `incomplete_manifest` status. The runner rejects mismatched status or failure codes. Documentation describes the five cases. No production verifier code is changed.

## Evaluation gate

At head `4ddd01ebda97fe1cbfca5e08d415ed2316059960`, the targeted test file passed locally against the Rust debug verifier built from the #731 source archive. The verifier source is unchanged in this follow-up. `cd python && python3 -m pytest --noconftest tests/test_signed_audit_export_bundle_demo.py -q` returned 6 passed. The focused run used `--noconftest` because the repository-wide session requires 8 GiB of free temporary disk space. Full CI is required on the updated head.

## Risk and limitations

The challenge uses a public synthetic fixture. It does not establish production security, independent replication, or resource-exhaustion resistance.

## Human approval gate

Pending maintainer review. No human approval is asserted. Preserve the original contributor attribution and resolve applicable CLA requirements before merging.
