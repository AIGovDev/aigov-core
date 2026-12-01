# Enforcing governance policies in an AI agent workflow

> Publication status: draft for external publication. This in-repository article is reproducible with the checked-in example; it is not yet a third-party publication.

Agent frameworks typically let a model propose a tool call and invoke a registered Python function. That is convenient, but it leaves a security question: which component decides whether a consequential call may run, and can the executor verify that decision before acting?

AIGov Core's smolagents reference example separates the model proposal, policy decision, human approval, and tool execution. Core evaluates an authorization request. A separate executor verifies Core's signed authorization and calls a registered performer only when the authorization is valid and scoped to the exact arguments.

## The flow

1. The agent proposes a registered read or write tool call.
2. The wrapper sends the proposal to Core for policy evaluation.
3. A read may be allowed; a write can return `REQUIRE_APPROVAL` and remain unexecuted.
4. A human approval is bound to the exact call. Core issues a scoped authorization.
5. The executor verifies the authorization, calls the registered performer once, and records a receipt.
6. Replays and altered arguments are denied.

The key design choice is that the policy response is not merely logged. The executor checks it before the callback runs.

## Reproduce the scenario

The example uses a deterministic local model stub. It needs no model download, API key, or network inference. The callback is synthetic and creates no external business effect.

From a source checkout, install the documented prerequisites and build/start the local database and Core binary as described in the [smolagents demo guide](../../examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration). With those prerequisites ready, run:

```bash
docker compose up -d db
cargo build --manifest-path rust/Cargo.toml --release --bin aigov_audit
python -m pip install -e "./python[agent-reference,runs-postgres]"
python examples/integrations/huggingface/smolagents_live.py \
  --binary ./rust/target/release/aigov_audit \
  --database-url "${AIGOV_DEMO_DATABASE_URL:-postgresql://postgres:postgres@127.0.0.1:5432/aigov}" \
  --output-dir /tmp/aigov-smolagents-demo
```

The recorded run has five decisions: `ALLOW` for a registered read, `REQUIRE_APPROVAL` for a write proposal, `DENY` for changed arguments, `ALLOW` for the exact approved call, and `DENY` for replay. CI runs the same Core-backed reference path. See the [example source](../../examples/integrations/huggingface/smolagents_live.py) and [trust-boundary guide](../integrations/smolagents-trusted-execution.md).

## What this does not protect

The adapter governs calls routed through its registered wrappers. Unwrapped shell, arbitrary Python, or another tool interface can bypass the policy path. The model in this test is scripted rather than a live LLM, and the callback is not a real refund, deployment, or other external action. A production integration must identify all action paths, protect the executor and its trust key, and fail closed when Core is unavailable.

A signed allow decision proves that the signer issued a scoped authorization under the configured key. It does not prove that the real-world action occurred or that a system is legally compliant.

## Sources

- [smolagents reference demo](../../examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration)
- [smolagents trust assumptions](../integrations/smolagents-trusted-execution.md)
- [AIGov Core repository](https://github.com/AIGovDev/aigov-core)
