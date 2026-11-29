# OpenTelemetry + AIGov example

Instrument **your** HTTP client spans around AIGov calls.

## Outline

1. Initialize OTel SDK + OTLP exporter in your service.
2. Wrap `AIGovClient.request_json` (or raw `fetch`) with `tracer.start_as_current_span("aigov.compliance_summary")`.
3. Attach attributes: `aigov.run_id`, `http.status_code`; never attach bearer tokens.

## Docs

`docs/integrations/opentelemetry-integration.md`.
