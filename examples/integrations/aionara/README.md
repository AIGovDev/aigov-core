# AIONARA-shaped offline fixture

This example uses synthetic task IDs and a local callback. It does not contact
AIONARA or establish independent operator execution. The standalone fixture
checks its own contract. The Core runner additionally exercises the signed
authorization boundary and verifies Core evidence.

Run from the repository root:

```sh
python3 examples/integrations/aionara/test_offline.py
PYTHONPATH=python python3 examples/integrations/aionara/run_core.py --binary /path/to/aigov-core --database-url "$DISPOSABLE_LOCAL_POSTGRES_URL"
```

The second command requires the built Core binary, Python SDK dependencies and
a disposable loopback PostgreSQL database. The reported fixture receipt is
synthetic. Its digest uses sorted compact JSON with UTF-8 encoding and SHA-256.
Core authorization and dispatch do not establish AIONARA completion or receipt.
No production credentials or task IDs are required.

## Contract and reference

The offline envelope follows the [AIONARA task actions contract](https://github.com/modarresi1913/AIONARA/blob/main/docs/a2a-commons-task-actions-v1.md) and its live smoke client. No live endpoint is called.

The prior [A2A reference at 2fd9dc7](https://github.com/AIGovDev/aigov-integrations/blob/2fd9dc7917159d4d362a059736e1f15156dc5e6a/A2A-REFERENCE.md)
covers a different A2A boundary. Its results do not validate this adapter.

Additional local contract tests:

```sh
python3 examples/integrations/aionara/test_adapter.py
```

The synthetic worker leaves the task in INPUT_REQUIRED after submission and
has no AIONARA receipt. Core's signed authorization and local execution receipt
are separate from AIONARA acceptance. The fixture digest is not a live receipt.
