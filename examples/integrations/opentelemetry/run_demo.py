"""Correlate a synthetic tool trace with real AIGov evidence on a local runtime."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_ROOT / "python"))
sys.path.insert(0, str(_ROOT / "examples/reference-runtime-common"))

from aigov_py.runtime import EvidenceEvent, RuntimeGovernanceClient
from aigov_py.runtime.adapters.opentelemetry import with_current_otel_trace
from flow import read_run
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from opentelemetry.sdk.trace.sampling import ALWAYS_ON


def run_demo(base: str, api_key: str, run_id: str) -> dict:
    """Opt-in live local demo; do not use production URLs or real customer data."""
    target = urlsplit(base)
    if (
        target.scheme != "http"
        or target.hostname not in {"localhost", "127.0.0.1", "::1"}
        or target.username
        or target.password
        or target.query
        or target.fragment
        or target.path not in {"", "/"}
    ):
        raise ValueError("demo requires a disposable loopback HTTP runtime")
    client = RuntimeGovernanceClient(base, api_key=api_key)
    provider = TracerProvider(sampler=ALWAYS_ON)
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("aigov.reference")
    submitted: dict[str, str] = {}
    trace = None

    def emit(event_id: str, event_type: str, payload: dict) -> None:
        event = EvidenceEvent(
            event_id=event_id,
            event_type=event_type,
            ts_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            actor="otel-reference",
            system="aigov-core-examples",
            run_id=run_id,
            payload=payload,
        )
        linked = with_current_otel_trace(event)
        nonlocal trace
        trace = linked.payload.get("external_trace")
        if trace is None:
            raise RuntimeError("expected an active OTel span")
        receipt = client.submit_evidence(linked)
        submitted[event_id] = receipt.record_hash

    try:
        with tracer.start_as_current_span("execute_tool lookup_demo_policy") as span:
            span.set_attribute("gen_ai.operation.name", "execute_tool")
            span.set_attribute("gen_ai.tool.name", "lookup_demo_policy")
            span.set_attribute("gen_ai.tool.type", "function")
            span.set_attribute("aigov.run_id", run_id)
            call_id = f"{run_id}-call"
            emit(
                call_id,
                "tool_call",
                {
                    "tool_name": "lookup_demo_policy",
                    "input_hash": hashlib.sha256(b"synthetic query").hexdigest(),
                },
            )
            # This local, read-only tool is deliberately synthetic. No external API or action.
            result_digest = hashlib.sha256(b"approval required").hexdigest()
            emit(
                f"{run_id}-output",
                "tool_output",
                {
                    "tool_name": "lookup_demo_policy",
                    "tool_call_event_id": call_id,
                    "output_hash": result_digest,
                },
            )
            span.set_attribute("aigov.tool_call_event_id", call_id)

        summary, export, verification = read_run(
            base=base, api_key=api_key, run_id=run_id, project=None, timeout=30
        )
        if (
            summary.get("verdict") != "BLOCKED"
            or export.get("decision", {}).get("verdict") != "BLOCKED"
        ):
            raise RuntimeError(
                "synthetic run must remain BLOCKED: lifecycle approvals are absent"
            )
        if (
            verification.get("ok") is not True
            or export.get("schema_version") != "aigov.audit_export.v1"
        ):
            raise RuntimeError("runtime did not verify exported evidence")
        if export.get("run", {}).get("run_id") != run_id:
            raise RuntimeError("export returned a different run")
        spans = exporter.get_finished_spans()
        if len(spans) != 1 or trace is None:
            raise RuntimeError("expected exactly one exported tool span")
        span_context = spans[0].context
        if (
            span_context is None
            or trace["trace_id"] != f"{span_context.trace_id:032x}"
            or trace["span_id"] != f"{span_context.span_id:016x}"
        ):
            raise RuntimeError("trace and span identifiers differ")
        events = export.get("evidence_events", [])
        chain = export.get("evidence_hashes", {}).get("log_chain", [])
        for event_id, digest in submitted.items():
            matching = [e for e in events if e.get("event_id") == event_id]
            records = [r for r in chain if r.get("event_id") == event_id]
            if (
                len(matching) != 1
                or matching[0].get("payload", {}).get("external_trace") != trace
            ):
                raise RuntimeError(f"missing or mismatched exported event {event_id}")
            if len(records) != 1 or records[0].get("record_hash") != digest:
                raise RuntimeError(f"missing or mismatched ledger record {event_id}")
        return {
            "run_id": run_id,
            "trace": trace,
            "records": submitted,
            "ledger_verdict": summary["verdict"],
            "ledger_verified": True,
        }
    finally:
        provider.shutdown()


def main() -> None:
    if os.environ.get("AIGOV_EXAMPLE_EXECUTE") != "1":
        print(
            "Dry run: set AIGOV_EXAMPLE_EXECUTE=1 to write two synthetic events to a local test runtime."
        )
        return
    base = os.environ.get("AIGOV_AUDIT_BASE_URL", "http://127.0.0.1:8088")
    api_key = os.environ.get("AIGOV_API_KEY", "")
    if not api_key:
        raise SystemExit("AIGOV_API_KEY required (use a disposable local runtime key)")
    run_id = f"otel-demo-{uuid.uuid4().hex}"
    print(json.dumps(run_demo(base, api_key, run_id), indent=2))


if __name__ == "__main__":
    main()
