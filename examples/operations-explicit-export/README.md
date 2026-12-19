# Reconcile signed customer exports against an explicit run inventory

**Scope limit:** Core exposes [authenticated, tenant-scoped export by known
run ID](../../docs/runtime-api-contract.md#export-get-apiexportrun_id).
The mounted public runtime contracts do not expose an authoritative tenant-wide
run enumeration or a frozen inventory snapshot. A compliance-workflow list
is not an inventory of the tenant ledger. The runtime response is an unsigned
audit-export JSON; signing is [an explicit separate
step](../../docs/signed-evidence-bundles.md). An audit-export signature does
not include a first-class tenant ID in its signing payload. A run identifier
can exist in two tenants. This example does **not** export all tenant data,
query a database as an administrator, or infer tenant ownership from a run ID
or the audit-export signature.

## Inputs and custody

- A trusted owner supplies and attests a finite scope and run inventory out of
  band. Fetch only those individually approved runs with the intended tenant's
  scoped bearer credential; on the runtime use
  `aigov export-run --run-id "$APPROVED_RUN_ID"`. No blanket service key or
  run-number probing. Capture the signed JSON files from the authorized issuer;
  keep service credentials and signing private keys out of the batch.
- The owner writes one row per expected signed export. Only whole-file
  SHA-256 values are pinned; a changed file needs the owner's explicit review.
  Publish the SHA-256 of the entire inventory through a separately trusted
  channel. Do not generate the expected inventory by listing what happened
  to arrive. Supply the trusted public-key store and its SHA-256 independently
  as well, never from the export package. A digest received together with an
  untrusted package is not an independent trust anchor.
- Use this shape, replacing the example values with the independently
  approved exact scopes, filenames, run IDs and file digests:

```json
{
  "schema": "aigov.customer_export_inventory.v1",
  "scope_reference": "release-audit-2026-12",
  "runs": [
    {
      "file": "release-001.json",
      "run_id": "release-001",
      "sha256": "<64 lowercase hex characters from the signed file>"
    }
  ]
}
```

The `scope_reference` is an operator label, not a Core-certified tenant
identifier. Store only plain, signed JSON in the listed source directory,
one approved file per listed run. Do not place other tenant materials,
staging keys, policy content or unrelated files beside them. Use a private,
stable input directory; the example is not an adversarial filesystem sandbox.

## Create and verify a local offline package

Use a trusted pinned installation of the Core Python CLI/library.

```sh
python examples/operations-explicit-export/reconcile.py collect \
  --inventory /private/authorized-inventory.json \
  --inventory-sha256 "$APPROVED_INVENTORY_SHA256" \
  --exports /private/signed-exports \
  --trust /private/trusted-public-keys.json \
  --trust-sha256 "$APPROVED_TRUST_SHA256" \
  --output /private/new-export-package

python examples/operations-explicit-export/reconcile.py verify \
  --package /private/new-export-package \
  --inventory-sha256 "$APPROVED_INVENTORY_SHA256" \
  --trust /private/trusted-public-keys.json \
  --trust-sha256 "$APPROVED_TRUST_SHA256"
```

A successful reconciliation means the exact stated run IDs, files and
signatures matched the independently pinned inventory. The output is a local
directory containing the pinned inventory and unchanged signed export bytes;
the trust roots are not copied. The verifier has no network operations.
It refuses missing or extra files, duplicate names or run IDs, symbolic
links, wrong pins, signed run-ID inconsistencies and unverifiable signatures.
Use authorized, encrypted transfer/storage for private exports. This tool
neither encrypts nor redacts them. ZIP package verification with attachments
remains a separate [existing tool](../../docs/signed-audit-export-verifier.md).

## Verify with two synthetic tenants

Run `test_live.py --core-binary /path/to/verified/aigov_audit --policy-repo
/path/to/pinned/aigov-core` with the same pinned Python libraries. The test
starts an authenticated Core only on loopback, creates disposable
tenant ledgers, generates temporary signing keys in memory and stops the
process on exit. Never substitute runtime credentials or real data.

[Observed test results](rehearsal-result.json): four positive package checks
and eleven fail-closed controls using the actual staging Core binary from
[artifact 17226093203](https://github.com/AIGovDev/aigov-core/actions/runs/50297464910/artifacts/17226093203)
(commit `0f3ed34cda21f2084b56ab846a5b38d54cbaf74a`). Both tenant keys could
independently export a run with the same ID; the other tenant could not read
an exclusive run, and the offline tool refused a trusted, signed same-ID file
from the wrong scope because its exact bytes did not match the authorized pin.
