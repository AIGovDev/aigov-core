"""Synthetic ticket effects with Langfuse v4 OTLP wire compatibility and AIGov evidence."""

import argparse
import base64
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

import requests
from opentelemetry.exporter.otlp.proto.http import Compression
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
    ExportTraceServiceResponse,
)
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExportResult
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.sdk.trace.sampling import ALWAYS_ON

_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_ROOT / "examples/reference-runtime-common"))

from aigov_py.runtime import EvidenceEvent, RuntimeGovernanceClient
from aigov_py.runtime.adapters.opentelemetry import with_current_otel_trace
from flow import read_run

_ROUTE = "/api/public/otel/v1/traces"
_SPAN_NAME = "execute_tool synthetic_ticket_close"
_ATTRIBUTES = {
    "gen_ai.operation.name": "execute_tool",
    "gen_ai.tool.name": "synthetic_ticket_close",
    "gen_ai.tool.type": "function",
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def loopback_base(value):
    parsed = urlsplit(value)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "::1"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "use a disposable loopback HTTP service, e.g. http://127.0.0.1:8088"
        )
    return value.rstrip("/")


class LoopbackSession(requests.Session):
    def __init__(self):
        super().__init__()
        self.trust_env = False

    def request(self, method, url, **kwargs):
        kwargs["allow_redirects"] = False
        return super().request(method, url, **kwargs)


def basic_key(public_key, secret_key):
    encoded = base64.b64encode(f"{public_key}:{secret_key}".encode()).decode("ascii")
    return f"Basic {encoded}"


def capture_server(want_auth):
    """Validate form and decode real OTLP/HTTP protobuf; not a Langfuse server."""
    received = []

    class Capture(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if (
                self.path != _ROUTE
                or self.headers.get("Content-Type") != "application/x-protobuf"
                or self.headers.get("x-langfuse-ingestion-version") != "4"
                or self.headers.get("Authorization") != want_auth
                or not 0 < length < 65536
            ):
                self.send_error(400)
                return
            message = ExportTraceServiceRequest.FromString(self.rfile.read(length))
            received.append(message)
            self.send_response(200)
            self.send_header("Content-Type", "application/x-protobuf")
            self.end_headers()
            self.wfile.write(ExportTraceServiceResponse().SerializeToString())

        def log_message(self, *_):
            pass

    return HTTPServer(("127.0.0.1", 0), Capture), received


def digest(state):
    return hashlib.sha256(state.encode("ascii")).hexdigest()


def read_state(path):
    with sqlite3.connect(path) as con:
        row = con.execute("SELECT status, revision FROM fixture").fetchone()
    require(row is not None, "fixture missing")
    return f"{row[0]}:{row[1]}"


def verify_wire(messages, expected):
    spans = {}
    for message in messages:
        for resource in message.resource_spans:
            require(
                {a.key: a.value.string_value for a in resource.resource.attributes}
                == {"service.name": "aigov-langfuse-synthetic"},
                "unexpected resource attributes",
            )
            for scope in resource.scope_spans:
                require(
                    scope.scope.name == "aigov.reference.langfuse", "unexpected scope"
                )
                for span in scope.spans:
                    key = (span.trace_id.hex(), span.span_id.hex())
                    require(key not in spans, "duplicate exported span")
                    require(
                        span.name == _SPAN_NAME
                        and not span.events
                        and not span.links
                        and not span.status.message
                        and not span.trace_state
                        and not span.parent_span_id
                        and len(span.attributes) == len(_ATTRIBUTES)
                        and {a.key: a.value.string_value for a in span.attributes}
                        == _ATTRIBUTES,
                        "unexpected data in telemetry",
                    )
                    spans[key] = span
    require(set(spans) == expected, "wire trace/span IDs do not match Core readback")


def submit(client, run_id, event_id, event_type, payload):
    event = EvidenceEvent(
        event_id=event_id,
        event_type=event_type,
        run_id=run_id,
        ts_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        actor="langfuse-reference",
        system="aigov-core-examples",
        payload=payload,
    )
    linked = with_current_otel_trace(event)
    return linked.payload["external_trace"], client.submit_evidence(linked).record_hash


def run(core, key, endpoint, auth, received=None):
    """Run once on fresh state, then repeat against already-closed state."""
    client = RuntimeGovernanceClient(core, api_key=key)
    provider = TracerProvider(
        sampler=ALWAYS_ON,
        resource=Resource({"service.name": "aigov-langfuse-synthetic"}),
    )
    memory = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(memory))
    tracer = provider.get_tracer("aigov.reference.langfuse")
    session = LoopbackSession()
    exporter = OTLPSpanExporter(
        endpoint=endpoint,
        headers={"Authorization": auth, "x-langfuse-ingestion-version": "4"},
        timeout=5,
        compression=Compression.NoCompression,
        session=session,
    )
    correlation = set()
    outcomes = []
    try:
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "fixture.sqlite"
            with sqlite3.connect(path) as con:
                con.execute(
                    "CREATE TABLE fixture (status TEXT NOT NULL, revision INTEGER NOT NULL)"
                )
                con.execute("INSERT INTO fixture VALUES ('open', 0)")
            for expected_before, expected_after in (
                ("open:0", "closed:1"),
                ("closed:1", "closed:1"),
            ):
                run_id = f"lf-reference-{uuid.uuid4().hex}"
                call_id = f"{run_id}-call"
                output_id = f"{run_id}-out"

                before = read_state(path)
                require(before == expected_before, "unexpected starting state")
                with tracer.start_as_current_span(
                    _SPAN_NAME, attributes=_ATTRIBUTES
                ) as span:
                    call_context, call_hash = submit(
                        client,
                        run_id,
                        call_id,
                        "tool_call",
                        {
                            "tool_name": "synthetic_ticket_close",
                            "input_hash": digest(before),
                        },
                    )
                    with sqlite3.connect(path) as con:
                        con.execute(
                            "UPDATE fixture SET status='closed', revision=revision+1 WHERE status='open'"
                        )
                    after = read_state(path)
                    require(after == expected_after, "unexpected final state")
                    out_context, out_hash = submit(
                        client,
                        run_id,
                        output_id,
                        "tool_output",
                        {
                            "tool_name": "synthetic_ticket_close",
                            "tool_call_event_id": call_id,
                            "output_hash": digest(after),
                        },
                    )
                    ctx = span.get_span_context()
                summary, bundle, verify = read_run(
                    base=core, api_key=key, run_id=run_id, project=None, timeout=30
                )
                require(
                    bundle.get("run", {}).get("run_id") == run_id
                    and bundle.get("schema_version") == "aigov.audit_export.v1"
                    and summary.get("verdict")
                    == bundle.get("decision", {}).get("verdict")
                    == "BLOCKED"
                    and verify.get("ok") is True,
                    "Core returned a wrong run, unverified ledger, or unexpected lifecycle verdict",
                )
                trace_id, span_id = f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"
                for event_id, context, receipt_hash in (
                    (call_id, call_context, call_hash),
                    (output_id, out_context, out_hash),
                ):
                    events = [
                        e
                        for e in bundle["evidence_events"]
                        if e["event_id"] == event_id
                    ]
                    records = [
                        r
                        for r in bundle["evidence_hashes"]["log_chain"]
                        if r["event_id"] == event_id
                    ]
                    require(
                        len(events) == len(records) == 1
                        and events[0]["payload"]["external_trace"] == context
                        and context["trace_id"] == trace_id
                        and context["span_id"] == span_id
                        and records[0]["record_hash"] == receipt_hash,
                        "Core record or correlation mismatch",
                    )
                observed = {
                    e["event_id"]: e["payload"] for e in bundle["evidence_events"]
                }
                require(
                    observed[call_id]["input_hash"] == digest(before)
                    and observed[output_id]["output_hash"] == digest(after)
                    and observed[output_id]["tool_call_event_id"] == call_id,
                    "exported evidence does not match independent fixture reads",
                )
                correlation.add((trace_id, span_id))
                outcomes.append(
                    {
                        "state_changed": before != after,
                        "ledger_verified": True,
                        "trace_id": trace_id,
                        "span_id": span_id,
                    }
                )
        spans = memory.get_finished_spans()
        require(len(spans) == len(correlation) == 2, "expected two distinct spans")
        require(
            exporter.export(spans) == SpanExportResult.SUCCESS,
            "OTLP HTTP export failed",
        )
        if received is not None:
            verify_wire(received, correlation)
        return outcomes
    finally:
        exporter.shutdown()
        provider.shutdown()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--capture", action="store_true", help="use built-in loopback OTLP capture"
    )
    mode.add_argument(
        "--langfuse", action="store_true", help="send to configured loopback Langfuse"
    )
    args = parser.parse_args()
    if not (args.capture or args.langfuse):
        print(
            "Dry run: select --capture or --langfuse with a disposable local runtime."
        )
        return
    core = loopback_base(
        os.environ.get("AIGOV_AUDIT_BASE_URL", "http://127.0.0.1:8088")
    )
    core_key = os.environ["AIGOV_API_KEY"]
    if args.langfuse:
        lf_base = loopback_base(os.environ["LANGFUSE_BASE_URL"])
        auth = basic_key(
            os.environ["LANGFUSE_PUBLIC_KEY"], os.environ["LANGFUSE_SECRET_KEY"]
        )
        outcomes = run(core, core_key, lf_base + _ROUTE, auth)
        target = "loopback Langfuse endpoint accepted OTLP HTTP; Langfuse readback not checked"
    else:
        auth = basic_key("disposable-public-key", "disposable-secret-key")
        server, received = capture_server(auth)
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            path = f"http://127.0.0.1:{server.server_port}" + _ROUTE
            outcomes = run(core, core_key, path, auth, received)
        finally:
            server.shutdown()
            worker.join()
            server.server_close()
        target = "local OTLP protobuf capture verified; no Langfuse server"
    print(json.dumps({"target": target, "cases": outcomes}, indent=2))


if __name__ == "__main__":
    main()
