# Pydantic AI deferred approval × AIGov Core

This local reference routes Pydantic AI's native deferred tool approval through the actual AIGov Core policy decision, signed authorization and trusted executor. A resume approval is **not** itself a Core authorization. The fixture records the reviewer decision using a separate approver identity and preserves the exact validated original arguments, framework tool call ID and fresh Core call ID in host-only state. It submits the actual resume arguments to Core; the executor runs only when Core returns a signed authorization. It reads committed effects independently from a separate SQLite connection. The model uses a scripted local FunctionModel, not an external model provider.

No proprietary Compliance Engine files or adapters are used. This example is covered by the repository's existing AGPL-3.0-only license.

## Run

From the repository root, use a fresh, **disposable PostgreSQL database** and the Rust Core binary from the same commit (base staging revision 91fe058cf9df44a9b85f0348c59ae8dc7dc69ffd); do not point this fixture at production. Use Python 3.12:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e './python[dev]'
pip install -r examples/integrations/pydantic-ai/requirements.txt
cargo build --manifest-path rust/Cargo.toml --release --locked --bin aigov_audit
PYDANTIC_AI_NO_BANNER=1 PYDANTIC_AI_NO_VERSION_CHECK=1 \
python examples/integrations/pydantic-ai/pydantic_ai_live.py \
  --binary rust/target/release/aigov_audit \
  --database-url 'postgresql://LOCAL_TEST_USER:LOCAL_TEST_PASSWORD@127.0.0.1:5432/EMPTY_TEST_DB' \
  --port 18688 --output /tmp/pydantic-ai-results.json
```

The launcher creates fresh synthetic keys and policies in a temporary directory, starts Core on loopback, and stops it after running. The CLI asserts each expected decision/effect relation and verifies exported Core evidence; it raises on discrepancies. It reports framework approval, native mapped Core decisions (if attempted), executor status, receipt counts and observed effects independently. The local demo never uses a hosted model, real customer data or a production service.

Acceptance criteria are below. See [validated results](VALIDATION.md) for the actual native runs, including their provenance and limitations.

| Scenario | Expected native decision / disposition | Expected effects |
|---|---|---:|
| Native framework decline | Not submitted | 0 |
| Approved and Core-authorized | ALLOW, receipt | 1 |
| Authorized no-op | ALLOW, receipt | 0 |
| Framework approval without Core review | REQUIRE_APPROVAL or DENY | 0 |
| Framework approval after Core reviewer rejects | DENY | 0 |
| Framework approval with changed arguments | DENY | 0 |
| Framework approval with Core revocation | DENY | 0 |
| Core unavailable on resume | INDETERMINATE | 0 |
| Replayed resume | No second execution or receipt | 1 total |

The framework's [deferred tools documentation](https://ai.pydantic.dev/deferred-tools/) distinguishes approval and authorization; this is a reference for an independent enforcement boundary, not a change to Pydantic AI or an upstream-supported integration.

## SDK-only negative checks

```sh
PYTHONPATH=python python -m pytest examples/integrations/pydantic-ai/test_pydantic_ai_flow.py -q
ruff check examples/integrations/pydantic-ai
ruff format --check examples/integrations/pydantic-ai
```

The tests use real Pydantic AI and the actual Core client's unavailable transport at loopback port 9. They never fake a Core approval. They cover a native pause/deny, framework approval with no host binding, override with no binding, and Core unavailable during binding, with no performer invocation. Passing them does **not** establish working authorization against a running Rust Core.

## Limitations

Only the registered write tool is mediated. The model cannot access reviewer credentials or invoke the raw performer via this tool schema, but all host components run in one Python process in the fixture. A real deployment must isolate the approving human, agent, executor and credentials, store original validated arguments and stable call IDs durably server-side, authenticate the reviewer, and prevent direct side-effect access. The in-memory map is intentionally limited to one deferred tool per run and is not durable, distributed, concurrent, multi-tenant infrastructure. The test form simulates human outcomes; it does not prove a human actually reviewed anything. Core checks authorization, not independent truth about external effects. Native executor receipts cannot prove arbitrary external effects or exactly-once execution. No external model quality, unwrapped tool paths, cross-process crash recovery, broad SDK version compatibility, formal safety guarantees or production deployment are claimed.
