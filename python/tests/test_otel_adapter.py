"""Optional OpenTelemetry SDK tests: no collector, external calls or production data."""

from __future__ import annotations

import json

import pytest
from aigov_py.runtime import EvidenceEvent, RuntimeGovernanceClient
from aigov_py.runtime.adapters.opentelemetry import with_current_otel_trace

pytest.importorskip("opentelemetry.sdk.trace")
from opentelemetry import baggage, context
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.sampling import ALWAYS_OFF, ALWAYS_ON


def event() -> EvidenceEvent:
    return EvidenceEvent(
        "evt",
        "tool_call",
        "2026-01-01T00:00:00Z",
        "demo",
        "demo",
        "run",
        {"tool_name": "lookup"},
    )


def test_no_context_is_unchanged() -> None:
    original = event()
    assert with_current_otel_trace(original) is original


@pytest.mark.parametrize("sampled", [True, False])
def test_active_span_sampling_and_no_baggage(sampled: bool) -> None:
    provider = TracerProvider(sampler=ALWAYS_ON if sampled else ALWAYS_OFF)
    token = context.attach(baggage.set_baggage("sensitive", "must-not-leak"))
    original = event()
    try:
        with provider.get_tracer("test").start_as_current_span(
            "execute_tool lookup"
        ) as span:
            linked = with_current_otel_trace(original)
            ctx = span.get_span_context()
            assert linked.payload["external_trace"] == {
                "trace_id": f"{ctx.trace_id:032x}",
                "span_id": f"{ctx.span_id:016x}",
                "trace_flags": f"{int(ctx.trace_flags):02x}",
                "propagation": "w3c_traceparent",
            }
            assert ctx.trace_flags.sampled == sampled
            assert "external_trace" not in original.payload
            assert "must-not-leak" not in json.dumps(linked.to_wire_dict())
            assert with_current_otel_trace(linked) is linked
        with (
            provider.get_tracer("test").start_as_current_span("different"),
            pytest.raises(ValueError, match="different external_trace"),
        ):
            with_current_otel_trace(linked)
    finally:
        context.detach(token)
        provider.shutdown()


def test_sdk_submission_retains_context_and_does_not_change_other_fields() -> None:
    class Transport:
        def request_json(self, spec, *, timeout_sec=None):
            self.spec = spec
            return {
                "ok": True,
                "record_hash": "a" * 64,
                "policy_version": "test",
                "environment": "dev",
            }

    transport = Transport()
    client = RuntimeGovernanceClient(
        "http://localhost:8088", api_key="fixture-key", transport=transport
    )
    provider = TracerProvider()
    try:
        with provider.get_tracer("test").start_as_current_span("tool"):
            linked = with_current_otel_trace(event())
        receipt = client.submit_evidence(linked)
        assert receipt.ok
        payload = json.loads(transport.spec.body)
        assert payload == linked.to_wire_dict()
        assert "fixture-key" not in json.dumps(payload)
        assert payload["payload"]["tool_name"] == "lookup"
    finally:
        provider.shutdown()


@pytest.mark.parametrize("fault", [None, "trace", "record", "verdict", "verification"])
def test_demo_checks_returned_evidence(monkeypatch, fault) -> None:
    import hashlib
    import importlib.util
    from pathlib import Path

    path = (
        Path(__file__).resolve().parents[2]
        / "examples/integrations/opentelemetry/run_demo.py"
    )
    spec = importlib.util.spec_from_file_location("otel_example_for_test", path)
    assert spec is not None and spec.loader is not None
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)

    class Transport:
        def __init__(self):
            self.events = []
            self.chain = []

        def request_json(self, spec, *, timeout_sec=None):
            assert spec.method == "POST"
            wire = json.loads(spec.body)
            digest = hashlib.sha256(spec.body).hexdigest()
            self.events.append(wire)
            self.chain.append({"event_id": wire["event_id"], "record_hash": digest})
            return {
                "ok": True,
                "record_hash": digest,
                "policy_version": "test",
                "environment": "dev",
            }

    transport = Transport()
    monkeypatch.setattr(
        demo,
        "RuntimeGovernanceClient",
        lambda base, api_key: RuntimeGovernanceClient(
            base, api_key=api_key, transport=transport
        ),
    )

    def read_run(**kwargs):
        verdict = "VALID" if fault == "verdict" else "BLOCKED"
        if fault == "trace":
            transport.events[0]["payload"]["external_trace"]["span_id"] = "0" * 16
        if fault == "record":
            transport.chain[0]["record_hash"] = "0" * 64
        return (
            {"verdict": verdict},
            {
                "schema_version": "aigov.audit_export.v1",
                "run": {"run_id": kwargs["run_id"]},
                "decision": {"verdict": verdict},
                "evidence_events": transport.events,
                "evidence_hashes": {"log_chain": transport.chain},
            },
            {"ok": fault != "verification"},
        )

    monkeypatch.setattr(demo, "read_run", read_run)
    if fault:
        with pytest.raises(RuntimeError):
            demo.run_demo("http://localhost:8088", "fixture", "test-run")
    else:
        result = demo.run_demo("http://localhost:8088", "fixture", "test-run")
        assert result["ledger_verdict"] == "BLOCKED"
        assert result["ledger_verified"] is True
        assert len(result["records"]) == 2
        assert {e["event_type"] for e in transport.events} == {
            "tool_call",
            "tool_output",
        }
        with pytest.raises(ValueError, match="loopback"):
            demo.run_demo("https://example.org", "fixture", "test-run")
