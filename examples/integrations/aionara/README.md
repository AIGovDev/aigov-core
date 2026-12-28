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
