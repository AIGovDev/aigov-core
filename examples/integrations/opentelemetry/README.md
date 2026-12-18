# OpenTelemetry + AIGov example

Link an OpenTelemetry tool span to AIGov evidence **before** submission. The demo emits two synthetic events (tool call and tool output), reads the tenant's export, checks their ingress record hashes against the export chain, checks the same trace/span IDs in both systems, and verifies that the ledger verdict stays `BLOCKED` (no lifecycle approvals were submitted).

## Run locally

Start a disposable dev runtime and use its test API key: [runtime quickstart](../../../docs/quickstart-runtime.md). Never point this example at production. From the repository root, with the Python SDK installed:

```bash
python -m pip install -r examples/integrations/opentelemetry/requirements.txt
python examples/integrations/opentelemetry/run_demo.py  # dry run
AIGOV_EXAMPLE_EXECUTE=1 AIGOV_AUDIT_BASE_URL=http://127.0.0.1:8088 \
  python examples/integrations/opentelemetry/run_demo.py
```

Set `AIGOV_API_KEY` separately to the disposable local key. Each run generates its own run and event IDs. The example uses an in-memory OTel exporter; no collector, external tool, LLM or customer data. It refuses non-loopback runtimes. Output contains generated correlation IDs, ledger record hashes and the runtime verdict, not credentials or raw tool inputs/outputs.

## Use the adapter

With `opentelemetry-api` installed, in an active span:

```python
from aigov_py.runtime.adapters.opentelemetry import with_current_otel_trace

linked_event = with_current_otel_trace(event)
receipt = client.submit_evidence(linked_event)
```

Use the same `linked_event` if retrying. No active span means no new metadata; conflicting existing trace metadata is rejected. The adapter only records W3C IDs and flags, never baggage or arbitrary span attributes. The external trace is a correlation hint in the evidence payload, not a credential, trusted identity, authorization or proof of execution. A successful span can coexist with a blocked governance decision; a valid evidence chain does not attest that an external span is genuine.

## Tests

```bash
cd python
python -m pytest -q tests/test_otel_adapter.py tests/test_trace_context.py
```

The SDK tests use real in-process OTel span contexts and a transport test double. The live example separately checks the actual runtime; the Rust HTTP integration suite covers trace metadata round-trip. No OTel dependency is added to the Rust server or the base Python package.

See [integration guide](../../../docs/integrations/opentelemetry-integration.md).
