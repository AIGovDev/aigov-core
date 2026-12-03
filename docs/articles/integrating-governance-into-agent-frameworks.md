# Integrating governance controls into an existing agent framework

> Publication status: draft for external publication. This in-repository article is reproducible with the checked-in example; it is not yet a third-party publication.

Adding a policy engine to an agent is not the same as enforcing a policy. A framework callback can observe tool calls, but if the agent still has another path to perform the same action, the policy is advisory.

A useful integration begins by drawing the actual action boundary: model proposal, policy evaluation, human approval when required, executor verification, side effect, and evidence receipt. The framework adapter should route every governed tool through the same gate and make refusal a real stop.

## AIGov Core's current integration boundary

The verified reference adapter targets `smolagents==1.26.0`. It routes registered tools through Core authorization and a separate executor. The executor checks a signed, argument-bound authorization before invoking the registered performer.

The interface matrix in the [repository README](../../README.md#integrations) also lists the HTTP API, Python SDK/CLI, GitHub Action examples, and local stdio MCP bridge. The LangChain-style tool hook is an example, not a verified enforcement adapter. No supported enforcement adapter is claimed for LangGraph, OpenAI Agents SDK, PydanticAI, CrewAI, or AutoGen.

## Run the reference integration

After installing Rust, Python 3.10+, Docker Compose/PostgreSQL and the example's Python extras, follow these commands:

```bash
docker compose up -d db
cargo build --manifest-path rust/Cargo.toml --release --bin aigov_audit
python -m pip install -e "./python[agent-reference,runs-postgres]"
python examples/integrations/huggingface/smolagents_live.py \
  --binary ./rust/target/release/aigov_audit \
  --database-url "${AIGOV_DEMO_DATABASE_URL:-postgresql://postgres:postgres@127.0.0.1:5432/aigov}" \
  --output-dir /tmp/aigov-smolagents-demo
```

The run covers an allowed read, a blocked write pending approval, changed-argument denial, exact approved execution, replay denial, and offline verification. See the [adapter implementation](../../examples/integrations/huggingface/smolagents_live.py) and [reproduction guide](../../examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration).

## Integration checklist

- Enumerate every route to a side effect, including shell, code execution, retries, and direct SDK access.
- Put policy evaluation outside model-controlled approval claims.
- Bind approvals to an immutable call digest and a short-lived executor audience.
- Have the executor verify authorization immediately before acting.
- Make duplicate use fail closed and bind the resulting receipt to the authorization.
- Test unavailable policy service, argument mutation, approval replay, revocation, and unwrapped-tool bypass.
- Pin trust keys separately from the evidence export.

## Limitations

This reference uses a deterministic scripted model and an in-process synthetic callback, not a live inference API or external service. The adapter only controls its registered wrappers. Core's general runtime governance overlay defaults to `off`; operators must configure an enforced mode and tenant allowlist where applicable. Hashes and signatures do not establish external truth or legal compliance.

## Sources

- [smolagents trusted-execution guide](../integrations/smolagents-trusted-execution.md)
- [Core API contract](../runtime-api-contract.md)
- [AIGov Core repository](https://github.com/AIGovDev/aigov-core)
