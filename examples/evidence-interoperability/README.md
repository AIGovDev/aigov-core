# Evidence interoperability mini-kit

Use this offline example to turn **signed** AIGov Core JSON exports into views suitable
for operators and business systems. It does not modify Core, deploy a service, or use
any customer data.

## Start here

Use Python 3.11+ and install AIGov Core's Python package from a reviewed Core revision
in a virtual environment. Run these commands from this example directory. Shape-only
commands need only the Python standard library. The other commands use Core's
`verify_signed_audit_export` with an **external** verification key configuration. Never
take that key configuration from the export, and never trust the included demo keys
outside this example.

```sh
python interop.py validate fixtures/export-1.json
python interop.py validate-jsonl fixtures/batch.jsonl
python interop.py diff fixtures/export-1.json fixtures/export-2.json --trust fixtures/trust-both.json
python interop.py csv fixtures/batch.jsonl --trust fixtures/trust-both.json --inventory fixtures/inventory.json
python interop.py record fixtures/export-2.json synthetic-release-2-e1 --trust fixtures/trust-new-only.json
python interop.py month fixtures/batch.jsonl 2026-01 --trust fixtures/trust-both.json --inventory fixtures/inventory.json
python interop.py codes
python -B test_interop.py
```

The monthly example is supposed to exit 1 with change `CHG-003` missing.
Replace the inventory with separately sourced release/change records; the example
cannot tell you whether your inventory lists every release that actually happened.
For a period with no evidence, supply an intentionally empty (zero-byte) JSONL file;
the monthly report then lists every expected release as missing. A missing file or
a file containing a blank or corrupt row is an input error, not an empty batch.

| Action | Entry point | What it establishes |
| --- | --- | --- |
| 11 — Compare exports | `diff` | Shows changes in authenticated run ID, environment, policy version and recorded verdict after independently checking both files. |
| 12 — Verified CSV | `csv` | Checks every row, rejects duplicate run IDs, emits no CSV on an invalid batch, and neutralizes spreadsheet formula prefixes. The optional change ID is external metadata. |
| 13 — JSONL input | `validate-jsonl` | Reads strict UTF-8/JSON, rejects duplicate JSON keys, and reports original one-based line numbers for malformed, blank and invalid rows. |
| 14 — Minimal profile | `envelope-profile.schema.json`, `validate` | Checks shape independently of Core. Passing shape validation says **nothing** about authenticity. The CLI profile also rejects noninteger spellings of signature versions. |
| 15 — Compatibility | Matrix below | Reports exactly what two tested source revisions accepted. |
| 16 — Change IDs | `--inventory` on `csv` or `month` | Joins on the verified run ID; rejects ambiguous inventory identifiers. The mapped change ID is not a signed part of the export. |
| 17 — Failure taxonomy | `codes` | Separates unavailable input, JSON/shape errors, missing trust, absent claimed issuer, signature/integrity rejection, and absence of matching evidence. Does not guess which signature was valid. |
| 18 — Key rotation | `fixtures/trust-both.json`, `fixtures/trust-new-only.json` | Both synthetic exports verify under overlap trust; the older export fails live verification when only the new key is allowed. No expiry or timestamp authority is simulated. |
| 19 — One-record view | `record` | Verifies the **whole** export and returns one event by ID. The projection is not a standalone proof; v1 does not provide an independent inclusion path. |
| 20 — Monthly reconciliation | `month` | Counts matched inventory rows; lists releases with no matching verified export and exits nonzero. Rejects malformed or unverifiable source rows instead of counting them as absent. |

## Tested compatibility

Two source revisions of the **same** released-version string, not an assurance
of compatibility with other versions. Both tests used Python 3.12. The v2 sample
is the signed `audit_export.json` member from
[`demo.valid.zip`](../signed-audit-export-bundle/README.md); the v3 samples are the
two generated files in this directory.

| Core source revision | Package metadata | Known v2 fixture | Two v3 rotation fixtures / CLI suite |
| --- | --- | --- | --- |
| [`296fc395`](https://github.com/AIGovDev/aigov-core/tree/296fc39571f77113e5ef5fee9c41a51b729d9056) | `0.4.0-rc.1` | Verified | 10/10 pass |
| [`0f3ed34c`](https://github.com/AIGovDev/aigov-core/tree/0f3ed34cda21f2084b56ab846a5b38d54cbaf74a) | `0.4.0-rc.1` | Verified | 10/10 pass |

Unknown envelope schemas, schema-valid but unsigned exports, and legacy
signatures without a bound v2/v3 document are deliberately not accepted.
The expected month comes from the operator inventory, not from signature
creation time. Matching a signed export says nothing about whether a production
target changed, the underlying policy was correct, or a release should proceed.
