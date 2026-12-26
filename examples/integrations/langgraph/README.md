# LangGraph interrupt/resume with Core-backed execution

A real LangGraph StateGraph requests authorization for one synthetic SQLite
ticket operation, pauses via LangGraph's native interrupt, and resumes only
through the registered AIGov Core SDK path. The graph's resume value is **not**
an authorization. The separately authenticated reviewer creates a Core
approval bound to the exact original tool, arguments and call ID. The
executor verifies the resulting signed authorization and current Core status
and records a receipt after performing the operation. Independent SQLite
queries measure the actual state changes, separately from graph output.

The demo exercises eight controls: approved write, rejected write, unreviewed
raw resume, revoked approval, approved no-op, changed arguments, replay and
Core unavailable. The changed-argument and replay controls directly exercise
the Core SDK/executor inside the same LangGraph scenario. The signed
authorization, Core event IDs and keys remain outside graph/checkpoint state.

## Reproduce

From the Core repository root (Python 3.12; disposable local PostgreSQL only):

```bash
pip install -e python
pip install -r examples/integrations/langgraph/requirements.txt
cargo build --manifest-path rust/Cargo.toml --release --locked --bin aigov_audit
python examples/integrations/langgraph/run_demo.py \
  --binary rust/target/release/aigov_audit \
  --database-url postgresql://postgres:postgres@127.0.0.1:5432/aigov_langgraph
```

All cases assert their outcome and print JSON. No model API, account,
production data, hosted tracer or paid service is required. Exit status
nonzero means a control failed.

## Trust assumptions and limitations

Only the registered ticket performer is governed. The demo's operator,
graph, and executor are in one trusted process; it is not an OS-level
isolation boundary. A production integration must isolate the executor and
approver credentials from agent-controlled code, authenticate the reviewer
UI and protect its host-owned binding. It must not treat a LangGraph
checkpoint, a raw resume command or an agent's self-report as ground truth.
The in-memory checkpointer is for the local example only; process restart,
multiple workers, adaptive LLMs, crash/recovery and race windows are not
covered here. No claim is made about official LangGraph endorsement,
production compatibility, or exactly-once execution across external systems.

## Local validation

On 26 December 2026, the example and the opt-in automated live suite both ran
using Python 3.12.16, LangGraph 1.3.6, PostgreSQL 16.2 (loopback TCP), and a
real Linux x86-64 release Core binary from the successful
[PR #708 reproducible-build workflow](https://github.com/AIGovDev/aigov-core/actions/runs/51625865546).
Artifact 17783139163 archive SHA-256:
`4374399e414c68e0b489a3bd745d8464cfd7ea5be16da19e3605a8a609af9fc6`.
The contained release binary and SDK wheel passed the artifact's SHA256SUMS.
Binary SHA-256: `1e22e22af1af6a5fcbd91b9b0c2cec72db2beb8570801353444b49a4990606c9`.
The workflow's PR head `b5c898ec5218e21e39a0e42031c149a6f3a33e9d` and
the staging checkout `91fe058cf9df44a9b85f0348c59ae8dc7dc69ffd` have identical
Git tree `72694ade6b4f9f3acae7c772772ca5cb3abe33ef`.

| Control | Core disposition | Executor performed | Independently observed effects | Receipt |
| --- | --- | --- | --- | --- |
| Approved | ALLOW | yes | 1 | yes |
| Denied | DENY | no | 0 | no |
| Raw resume without review | DENY | no | 0 | no |
| Revoked | DENY | no | 0 | no |
| Approved no-op | ALLOW | yes | 0 | yes |
| Changed arguments then exact original | altered DENY, original ALLOW | original only | 1 | yes |
| Replay after original | original ALLOW, replay executor refusal | original only | 1 | yes |
| Core unreachable | INDETERMINATE | no | 0 | no |

The raw observed dispositions are in [results.jsonl](results.jsonl), including
Core's rejection reasons and the replay executor reason. All 44 Core-chain
and SDK offline evidence checks passed. The second, separate live pytest run
used a fresh database and passed 8/8 tests. Ruff lint and format checks passed.
These are scoped local scripted outcomes, not independent external validation.

Run the opt-in tests against your own fresh database:

```bash
pip install pytest
AIGOV_LANGGRAPH_TEST_BINARY="$PWD/rust/target/release/aigov_audit" \
AIGOV_LANGGRAPH_TEST_DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:5432/aigov_langgraph_test \
python -m pytest -q examples/integrations/langgraph/test_live.py
```

Without both live test settings pytest reports skips, not passes. The local
binary's deliberate absence of Docker is handled by terminating the exact
Core child PID returned by the SDK launcher. The test service's database is
operator-owned and not deleted by the demo.
