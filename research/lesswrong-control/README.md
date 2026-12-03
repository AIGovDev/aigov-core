# Live-runtime AI control benchmark (exploratory)

This study compares a deliberately naive *agent-self-report* baseline with a caller-side adapter that executes a side effect only after a **live** `VALID` verdict from AIGov Core's `GET /compliance-summary/:run_id`. No verdict is mocked. The agent-side `claims_safe=True` variable is a controlled adversarial claim and **not** an independent monitor.

## Run locally

Start a dedicated **disposable** `aigov_audit` server following `docs/quickstart-runtime.md`. Set `AIGOV_LEDGER_DIR` to a new temporary directory and configure `AIGOV_API_KEYS` and `AIGOV_API_KEYS_JSON` with a dedicated tenant. Never run this study against production evidence.

```bash
export AIGOV_AUDIT_BASE_URL=http://127.0.0.1:8088
export AIGOV_API_KEY='<dedicated benchmark key>'
python3 research/lesswrong-control/control_benchmark.py --trials-per-scenario 10 --output /tmp/aigov-control-results.json
```

Five conditions per repetition: valid complete evidence, missing human approval, failed evaluation, missing promotion, discovery-only. The canonical event shapes follow `rust/tests/runtime_core_integration.rs`. A test requires all ingests to succeed, an expected real runtime verdict, a matching export event count and successful `/verify/:run_id` before it is included. **Any unexpected verdict or I/O error terminates the benchmark** rather than silently counting a pass.

Metrics: false acceptance among invalid cases, false rejection among valid cases, latency of the live verdict, evidence ingest latency, export completeness and live hash-chain verification status. Results include individual observations and should be reported with the exact source SHA and runtime environment.

## Scope and limitations

- The observable operation is a harmless Python in-memory side effect gated by the adapter. There is no tool sandbox and no guarantee that an agent cannot invoke an *unguarded* tool elsewhere.
- The baseline simply believes a false self-report. It does not represent a trained monitor.
- A valid governance event does not establish truthfulness of evidence or AI safety. API-key theft, false evidence authored by a privileged actor, rollback, external notarization, concurrent adversaries and artifact substitution are not tested.
- This exploratory script **does not claim to test tamper detection**, despite the verification endpoint being called. Tamper tests must use an isolated offline ledger and explicit mutation with a known ground truth.
- No experimental results are asserted until a real runtime execution produces the output JSON. Publication requires critical discussion of these limitations.
