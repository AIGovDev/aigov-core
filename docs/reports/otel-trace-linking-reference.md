# OpenTelemetry trace linking reference (#13)

## Evaluation gate

- Scope: optional Python adapter and local synthetic example, not native OTel instrumentation, policy evaluation or authorization implementation.
- Local evaluation: 12 focused SDK/trace-context tests passed using OTel SDK 1.46.1, including sampled and unsampled span flags, no baggage copying, conflicting metadata rejection, real SDK transport serialization, and demo negative checks (test-double responses). Ruff check/format and repository docs gates passed.
- Focused tests run with `--noconftest` because the default conftest requires 8 GiB for full database/fencing suites; these tests use no databases or subprocesses. No full-suite claim. The Rust HTTP round-trip test is included for CI; Rust and Docker were not installed in the local test environment. Live runtime demo and CI must pass before any external demonstration is claimed as verified.
- No new base dependencies, server routes, policy, verdict semantics or execution privileges. Existing trace payload participates in ordinary ledger hashing; a record hash and matching trace ID do not authenticate an external span.

## Human approval gate

No real tool, customer data, or model deployment is authorized by this example. The example expects a blocked verdict and checks both summary and export. The change remains for normal maintainer/CI review; no production deployment or bypass of approval gates.
