# Basic runtime client (curl)

Copy-pasteable smoke flow against the **`aigov_audit`** HTTP runtime (ledger-authoritative core).

## Prerequisites

- A running `aigov_audit` process (`make run-audit` from the repository root).
- `AIGOV_LEDGER_DIR`, `AIGOV_API_KEYS`, and `AIGOV_API_KEYS_JSON` configured on the server (see [docs/quickstart-runtime.md](../../docs/quickstart-runtime.md)).

## Tenant isolation

- Ledger tenant is resolved **only** from `Authorization: Bearer <api_key>` via `AIGOV_API_KEYS_JSON`.
- `X-AIGov-Project` is optional **metadata** (labels, metering hints) and **does not** select the ledger tenant.

## Run the smoke script

```bash
export AIGOV_AUDIT_BASE_URL="http://127.0.0.1:8088"
export AIGOV_API_KEY="<same secret as in AIGOV_API_KEYS>"
export AIGOV_RUN_ID="smoke-$(date +%s)"

./examples/basic-runtime-client/smoke-runtime.sh
```

The script calls, in order:

1. `POST /evidence`
2. `GET /compliance-summary/:run_id`
3. `GET /api/export/:run_id`
4. `GET /verify/:run_id`

With only a discovery event ingested, the compliance verdict is typically **BLOCKED** (missing lifecycle evidence). That is expected for a minimal smoke.

## Fixtures

- [`fixtures/discovery-event.json`](fixtures/discovery-event.json) — minimal ingest payload.
