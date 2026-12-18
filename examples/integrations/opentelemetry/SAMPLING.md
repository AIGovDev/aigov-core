# OpenTelemetry sampling and ledger evidence

This is a local synthetic check, not a production sampling study. It complements the example in [README.md](README.md) by running an independent `ALWAYS_OFF` probe after the unchanged sampled demo. No real tool side effect or authorization decision is established by the presence or absence of a span.

Verified on AIGov Core commit `131f135f8a8f0800f319397ade48188f1e8c9915`, Rust 1.100.1, Python 3.12.16 and OpenTelemetry SDK 1.46.1. Use a disposable checkout, with no production environment variables loaded.

```bash
git clone https://github.com/AIGovDev/aigov-core.git aigov-otel-repro
cd aigov-otel-repro
git checkout --detach 131f135f8a8f0800f319397ade48188f1e8c9915
cargo +1.100.1 build --locked --manifest-path rust/Cargo.toml --bin aigov_audit -j 2
python3.12 -m venv .venv-otel
.venv-otel/bin/python -m pip install -e ./python -r examples/integrations/opentelemetry/requirements.txt
```

Save as `otel_unsampled_probe.py` in the repository root:

```python
import os
import uuid
from datetime import UTC, datetime

from aigov_py.runtime import EvidenceEvent, RuntimeGovernanceClient
from aigov_py.runtime.adapters.opentelemetry import with_current_otel_trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.sdk.trace.sampling import ALWAYS_OFF

run_id = f"otel-unsampled-{uuid.uuid4().hex}"
event_id = f"{run_id}-call"
provider = TracerProvider(sampler=ALWAYS_OFF)
exporter = InMemorySpanExporter()
provider.add_span_processor(SimpleSpanProcessor(exporter))
client = RuntimeGovernanceClient(os.environ["AIGOV_AUDIT_BASE_URL"], api_key=os.environ["AIGOV_API_KEY"])
with provider.get_tracer("aigov.sampling_probe").start_as_current_span("execute_tool lookup_demo_policy") as span:
    context = span.get_span_context()
    assert context.is_valid and not context.trace_flags.sampled
    ev = EvidenceEvent(event_id=event_id, event_type="tool_call", ts_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"), actor="otel-reference", system="aigov-core-examples", run_id=run_id, payload={"tool_name":"lookup_demo_policy"})
    linked = with_current_otel_trace(ev)
    trace = linked.payload["external_trace"]
    assert trace["trace_id"] == f"{context.trace_id:032x}"
    assert trace["span_id"] == f"{context.span_id:016x}"
    assert int(trace["trace_flags"], 16) & 1 == 0
    receipt = client.submit_evidence(linked)
assert len(exporter.get_finished_spans()) == 0
import sys
sys.path.insert(0, "examples/reference-runtime-common")
from flow import read_run
summary, bundle, verified = read_run(base=os.environ["AIGOV_AUDIT_BASE_URL"], api_key=os.environ["AIGOV_API_KEY"], run_id=run_id, project=None, timeout=30)
assert summary["verdict"] == "BLOCKED" and verified["ok"] is True
event = next(e for e in bundle["evidence_events"] if e["event_id"] == event_id)
assert event["payload"]["external_trace"] == trace
record = next(r for r in bundle["evidence_hashes"]["log_chain"] if r["event_id"] == event_id)
assert receipt.record_hash == record["record_hash"]
print(f"Unsampled probe: 0 exported OTel spans, 1 persisted evidence event, flags={trace['trace_flags']}; receipt hash matched.")
provider.shutdown()
```

Save as `otel_loopback.sh` and run `bash otel_loopback.sh` from the checkout root. It uses an ephemeral loopback port and cleans up the temporary ledger.

```bash
#!/usr/bin/env bash
set -euo pipefail
py="$PWD/.venv-otel/bin/python"
dir="$(mktemp -d)"
pid=
cleanup() {
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$dir"
}
trap cleanup EXIT
export AIGOV_LEDGER_DIR="$dir/ledger"
mkdir -p "$AIGOV_LEDGER_DIR"
export AIGOV_API_KEY="$("$py" -c 'import secrets; print(secrets.token_urlsafe(32))')"
export AIGOV_API_KEYS="$AIGOV_API_KEY"
export AIGOV_API_KEYS_JSON="{\"$AIGOV_API_KEY\":\"local-dev\"}"
export AIGOV_POLICY_DIR="$PWD/rust" AIGOV_POLICY_STRICT=true AIGOV_ENVIRONMENT=dev AIGOV_BIND=127.0.0.1:0
rust/target/debug/aigov_audit >"$dir/server.log" 2>&1 &
pid=$!
base=
for _ in $(seq 1 50); do
  base=$(sed -n 's/^aigov listening on \(http:\/\/127\.0\.0\.1:[0-9][0-9]*\)$/\1/p' "$dir/server.log" | tail -n 1)
  [[ -n "$base" ]] && curl --noproxy '*' -fsS "$base/health" >/dev/null && break
  kill -0 "$pid" || { sed "s/$AIGOV_API_KEY/<masked>/g" "$dir/server.log"; exit 1; }
  sleep .2
done
[[ "$base" =~ ^http://127\.0\.0\.1:[0-9]+$ ]]
export AIGOV_AUDIT_BASE_URL="$base" AIGOV_EXAMPLE_EXECUTE=1 NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
"$py" examples/integrations/opentelemetry/run_demo.py
"$py" ./otel_unsampled_probe.py
```

Observed: the sampled demo exported one tool span, matched two ingest receipt hashes to ledger records, and returned `ledger_verdict: BLOCKED` and `ledger_verified: true`. The latter verifies this run's ledger, not whether a real action took effect. The unsampled control printed:

```text
Unsampled probe: 0 exported OTel spans, 1 persisted evidence event, flags=02; receipt hash matched.
```

The check tests the sampled bit, not the entire flags byte. A non-sampling flag may remain set. The link direction is W3C trace context stored in evidence; this does not implement a decision-correlation ID shared across spans and decisions.
