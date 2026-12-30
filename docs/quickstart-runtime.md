# AIGov Core audit runtime quickstart

Run the open-source **`aigov_audit`** binary: append evidence to a tenant-scoped ledger, read a ledger-authoritative compliance verdict, export an audit bundle, and verify the hash chain.

This guide uses **AIGov Core** terminology only. It does not start a hosted SaaS stack, background polling loop, or platform dashboard.

## What you need

| Requirement | Notes |
|-------------|--------|
| Rust toolchain | Build `aigov_audit` |
| `AIGOV_LEDGER_DIR` | For this local run, set a writable ledger directory such as `./.aigov-ledger` (step 1). |
| `AIGOV_API_KEYS` | Set the comma-separated bearer allowlist for this authenticated example, e.g. `<key>`. Only use the no-key mode for single-tenant development. See the [runtime contract](runtime-api-contract.md#authentication-and-tenant-isolation). |
| `AIGOV_API_KEYS_JSON` | Required at startup when the allowlist is nonempty. Map each key to its ledger tenant, e.g. `{"<key>":"local-dev"}`. `X-AIGov-Project` is metadata and cannot select or isolate a ledger. |
| `AIGOV_POLICY_DIR` | For the development policy in step 1, point this at `./rust`, which contains `policy.dev.json`. |
| `AIGOV_BIND` | Optional for local runs. Step 2 uses the default `127.0.0.1:8088`. [Docker Compose](../docker-compose.yml) explicitly sets `0.0.0.0:8088` inside the container. |

PostgreSQL is **optional** for core ledger routes. It is only required when you enable DB-issued API keys or want `GET /ready` to check migrations.

## 1) Generate an API key and tenant mapping

```bash
export AIGOV_API_KEY="$(python3 - <<'PY'
import secrets
print(secrets.token_urlsafe(32))
PY
)"
export AIGOV_LEDGER_DIR="$(pwd)/.aigov-ledger"
mkdir -p "$AIGOV_LEDGER_DIR"

# Server-side (both are required when AIGOV_API_KEYS is set):
export AIGOV_API_KEYS="$AIGOV_API_KEY"
export AIGOV_API_KEYS_JSON="{\"$AIGOV_API_KEY\":\"local-dev\"}"
export AIGOV_ENVIRONMENT=dev
export AIGOV_POLICY_DIR="$(pwd)/rust"
```

**Tenant isolation:** the ledger tenant is **`local-dev`** because that is the value in `AIGOV_API_KEYS_JSON` for your bearer secret.

**Not tenant isolation:** `X-AIGov-Project` is optional metadata (project label, usage attribution) only.

## 2) Start the runtime

```bash
make run-audit
```

Default bind: `http://127.0.0.1:8088` (`AIGOV_BIND` overrides).

In another terminal:

```bash
export AIGOV_AUDIT_BASE_URL="http://127.0.0.1:8088"
export AIGOV_API_KEY="<same value as above>"
curl -sS "$AIGOV_AUDIT_BASE_URL/health"
curl -sS "$AIGOV_AUDIT_BASE_URL/status"
```

`GET /ready` performs **non-mutating** dependency checks (no ledger appends).

## 3) Smoke the core route sequence

### curl (basic client)

```bash
export AIGOV_RUN_ID="quickstart-$(date +%s)"
chmod +x examples/basic-runtime-client/smoke-runtime.sh
./examples/basic-runtime-client/smoke-runtime.sh
```

Calls, in order:

1. `POST /evidence`
2. `GET /compliance-summary/:run_id`
3. `GET /api/export/:run_id`
4. `GET /verify/:run_id`

With a single discovery event, the verdict is usually **BLOCKED** (missing required lifecycle evidence). That is normal for a minimal smoke.

**Offline signed bundle verification** (no running server): [`signed-audit-export-verifier.md`](signed-audit-export-verifier.md) and `examples/signed-audit-export-bundle/demo.valid.zip`.

### Python (stdlib SDK)

```bash
cd python && python3 -m venv .venv && source .venv/bin/activate && pip install -e . && cd ..
python3 examples/python-runtime-client/run_runtime_smoke.py
```

Optional LangChain-style hook (existing adapter, dry-run by default):

```bash
export AIGOV_EXAMPLE_EXECUTE=1
python3 examples/python-runtime-client/langchain_tool_hook.py
```

## 4) Reach VALID (full lifecycle)

Append the governance lifecycle events for your `run_id` (data registration, training, evaluation, risk review, human approval, promotion). The integration test golden path in `rust/tests/runtime_core_integration.rs` is the reference ordering.

Then:

```bash
curl -sS -H "Authorization: Bearer $AIGOV_API_KEY" \
  "$AIGOV_AUDIT_BASE_URL/compliance-summary/$AIGOV_RUN_ID"
```

Expect `"verdict": "VALID"` when promotion state is `promoted` and required evidence is satisfied.

## Related docs

- [runtime-api-contract.md](runtime-api-contract.md) — mounted routes and auth rules
- [../api/aigov-http-v1.openapi.yaml](../api/aigov-http-v1.openapi.yaml) — full HTTP contract (platform routes labeled `platform-only`)
- [../examples/basic-runtime-client/README.md](../examples/basic-runtime-client/README.md)
- [../examples/python-runtime-client/README.md](../examples/python-runtime-client/README.md)
