# Langfuse v4 OTLP + AIGov Core

This local example closes a disposable SQLite ticket, then repeats the same tool on the already-closed record. Independent database reads show one change and one no-op. No model, remote tool, approval workflow or production data is involved.

- The OpenTelemetry exporter emits two synthetic spans via OTLP/HTTP protobuf using [Langfuse's v4 ingestion contract](https://langfuse.com/integrations/native/opentelemetry/migration-to-v4): Basic auth, `x-langfuse-ingestion-version: 4`, and `/api/public/otel/v1/traces`. Spans have fixed operation, tool and service labels; no ticket ID, text, arguments, state, evidence content or customer data. Correlation carries only the native opaque trace/span IDs.
- The AIGov Python adapter copies W3C context **from each span into evidence**. The example verifies the linked call/output events, their ingest receipt hashes, the exported state digests, and the Core ledger. It does not publish an AIGov record ID into Langfuse, implement a Langfuse-to-ledger lookup, or treat a trace ID as proof of effect. `BLOCKED` is the expected **lifecycle** verdict because this example submits no promotion approvals; it is not the SQLite action's authorization status.

## Run with local OTLP capture

Start a disposable [AIGov Core runtime](../../../docs/quickstart-runtime.md) on loopback. From the repository root with its test key in `AIGOV_API_KEY`:

```bash
python -m venv .venv-langfuse
.venv-langfuse/bin/python -m pip install -e ./python -r examples/integrations/langfuse/requirements.txt
AIGOV_AUDIT_BASE_URL=http://127.0.0.1:8088 \
  .venv-langfuse/bin/python examples/integrations/langfuse/run_demo.py --capture
```

The local receiver decodes the real exporter payload, validates the path, auth shape and v4 header, and checks both spans' IDs and exact attribute allowlist against the ledger correlation. Expect `state_changed` true then false and `ledger_verified` true twice. This mode does **not** run Langfuse or verify its persistence or UI.

## Optional: point at an already running local Langfuse v4

With an explicitly configured disposable self-hosted project at `LANGFUSE_BASE_URL=http://127.0.0.1:3000` and its own `LANGFUSE_PUBLIC_KEY` and `LANGFUSE_SECRET_KEY` in the environment, run the same command with `--langfuse` instead of `--capture`. It checks HTTP export success, not server-side storage; to verify ingestion in that deployment, look up the printed trace IDs using the [Observations v2 API](https://api.reference.langfuse.com/) or UI. Remote hosts are rejected by design. The two services have separate keys; do not copy credentials into commands or telemetry.
