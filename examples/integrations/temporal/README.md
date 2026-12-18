# AIGov Core + Temporal: re-check approval after Worker replacement

Temporal remembers where a workflow paused; Core decides whether the exact
ticket update is still authorized when the workflow resumes. In each scenario
a first Temporal Worker checkpoints a wait, then shuts down. The orchestrator
signals the still-running workflow while no Worker polls its queue. A second
Worker resumes from Temporal history. Its Activity checks the original approval
with Core immediately before invoking the trusted executor.

| Approval while Worker is offline | Expected Core decision | Synthetic ticket changes |
| --- | --- | --- |
| Remains current | ALLOW, receipt recorded | 1 |
| Revoked by original approver | DENY | 0 |

## Run locally

Use Python 3.12, a release Core binary from this checkout, and a **fresh,
disposable local PostgreSQL database**. The Temporal Python SDK's local test
server downloads a CLI executable on first use; no hosted Temporal or model
API is used. Do not point the example at production.

```sh
cargo build --manifest-path rust/Cargo.toml --release --locked --bin aigov_audit
createdb aigov_temporal_demo
python -m pip install -e './python[agent-reference]' -r examples/integrations/temporal/requirements.txt
python examples/integrations/temporal/run_demo.py \
  --binary rust/target/release/aigov_audit \
  --database-url 'postgresql://<local-user>@127.0.0.1/aigov_temporal_demo'
```

The two JSON lines report the observed decision, receipt, effect count and
evidence verification. The tool is only an in-process synthetic callback, not a
real ticket API. The harness stops and replaces the Temporal Worker while Core
and the Python orchestrator remain live; this is not a hard crash, clustered
deployment, or test of an Activity crashing after an external side effect.
There is no claim of atomic revocation with an external system or exactly-once
external execution. The simulated approver uses a separate Core identity;
this example does not replace Temporal's orchestration or supply an approval UI.
Never put signing keys or bearer authorizations in Temporal history.
