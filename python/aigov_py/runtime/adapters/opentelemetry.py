"""Optional OTel correlation for evidence; the ledger remains authoritative."""

from __future__ import annotations

from dataclasses import replace

from aigov_py.runtime.models import EvidenceEvent
from aigov_py.trace_context import parse_traceparent


def with_current_otel_trace(event: EvidenceEvent) -> EvidenceEvent:
    """Return evidence linked to the active W3C span, without mutating the input.

    Call once before first submission and reuse the returned event for retries.
    Missing/invalid context leaves evidence unchanged. Conflicting existing
    metadata is not silently replaced. Trace IDs are opaque correlation metadata,
    never authorization, identity, or proof that a tool ran. No baggage, prompt,
    credentials or span attributes are copied. The OTel API is optional.
    """
    try:
        from opentelemetry.trace.propagation.tracecontext import (
            TraceContextTextMapPropagator,
        )
    except ImportError as exc:
        raise RuntimeError("install opentelemetry-api to enable trace linking") from exc

    carrier: dict[str, str] = {}
    TraceContextTextMapPropagator().inject(carrier)
    external_trace = parse_traceparent(carrier.get("traceparent"))
    if external_trace is None:
        return event
    if "external_trace" in event.payload:
        if event.payload["external_trace"] != external_trace:
            raise ValueError("evidence already has a different external_trace")
        return event
    return replace(event, payload={**event.payload, "external_trace": external_trace})
