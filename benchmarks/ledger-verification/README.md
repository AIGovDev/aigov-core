# Rust long-ledger verification benchmark

This benchmark times AIGov Core's production Rust JSONL hash-chain verifier,
`aigov_audit::verify_chain::verify_chain`, on deterministic synthetic ledgers.
It complements the existing Python in-memory microbenchmarks; it does not replace
the HTTP, PostgreSQL, durability, or concurrent-writer tests.

## Run

From the repository root, with Rust stable installed:

```bash
make long-ledger-verification-benchmark
```

Defaults are 1,000, 10,000, and 100,000 records, a 256-byte payload, one
unrecorded warm-up per scenario, and five timed iterations. Override them with
`AIGOV_LEDGER_BENCHMARK_SIZES` (comma-separated counts up to 1,000,000) and
`AIGOV_LEDGER_BENCHMARK_ITERATIONS` (1–100). The output defaults to
`benchmark-runs/ledger-verification.json` (ignored by Git) and can be overridden
with `AIGOV_LEDGER_BENCHMARK_OUT`. The JSON includes a dataset SHA-256, revision,
Rust compiler, operating system, architecture, raw samples, median, and
nearest-rank p95.

A first raw result is now committed at
[docs/evidence/benchmarks/ledger-verification-run-2026-11-30.json](../../docs/evidence/benchmarks/ledger-verification-run-2026-11-30.json),
with the [summary and provenance](../../docs/evidence/benchmarks/ledger-verification-report-2026-11-30.md).
It comes from successful GitHub Actions run 70 (PR #537), with 1,000, 10,000,
and 100,000 records, five iterations, and the same benchmark source currently
in this branch. Treat it as a single hosted-runner reference snapshot, not a
universal baseline. The manual workflow remains available for repeat runs.

Scenarios verify an intact chain and detect a hash alteration at the first,
middle, or last record. The regular Rust integration test separately checks a
small valid chain and a tampered chain; it does not run timing workloads.

## Reproducibility and comparisons

The event payloads and chain construction are deterministic. Timings are not:
they depend on hardware, compiler, filesystem, and OS-managed cache state. For a
comparison, retain the generated JSON, keep the workload and environment fixed,
and repeat the full command on the same machine. Do not turn a single run into a
universal performance claim or a CI timing threshold.

The existing Python hash-chain benchmarks use in-memory data and Python code;
they are useful as a reference workload but are not an apples-to-apples runtime
competitor. This benchmark makes no comparative performance claim against other
products. A fair cross-product study needs aligned record formats, trust and
failure semantics, hardware, and independent runs. No such results are currently
published.

## Scope limits

This measures the file-backed Rust chain verifier only. It does not measure HTTP
request latency, PostgreSQL, concurrent appends, fsync durability, signed-bundle
verification, or cold-cache performance. Synthetic payloads are not a substitute
for customer traces.
