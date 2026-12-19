# What does this evidence prove?

A recorded approval, a successful tool response, and an observed state change answer different questions. Keep them separate when reviewing a run.

| Evidence | What it supports | What it does not establish |
| --- | --- | --- |
| **Approval** | The scoped decision is recorded for a specific proposed action. The [smolagents approval flow](integrations/smolagents-trusted-execution.md#write-approval-flow) binds the decision to the original request and reevaluates that request before invocation. | That the tool ran or that the target changed. |
| **Tool response or execution receipt** | The tool reported an outcome, or the executor recorded a receipt. In the [Prefect results](../examples/integrations/prefect/smoke-results.jsonl), the same `reported_success` appears with `OBSERVED_EFFECT`, `APPROVED_NO_EFFECT`, and `UNKNOWN`. | A successful report or receipt alone does not establish an effect. |
| **Commit at the target** | The target accepted a state change at its own commit boundary. In the [synthetic SQLite performer](../examples/integrations/huggingface/smolagents_live.py), the update and the conditional effect row are in one transaction. | That the action had valid approval, or that effects on other systems also occurred. |
| **Independent read-back** | A before-and-after read of the target, separate from the tool's return value, can test the claimed transition. The [synthetic ticket checkpoints](../examples/integrations/huggingface/README.md#prerequisites-and-one-command-run) distinguish pending → resolved from resolved → resolved. | That another service changed, or that the reader or its source is independent in a production trust model. |
| **Unknown** | The target was unreadable or the observed state did not match a supported outcome. The [Prefect observer](../examples/integrations/prefect/demo.py) returns `UNKNOWN` rather than guessing. | Neither success nor failure. Do not equate it with a confirmed no-op or a call that was never attempted. |

The smolagents fixture reported **0, 1, 0** committed changes for a denied call, an approved call, and an approved no-op, respectively. See the [fixture and its scope](../examples/integrations/huggingface/README.md#inspect-the-result). These are synthetic observations, not measurements of production effects.

A [ledger check](runtime-api-contract.md#mounted-routes) verifies the integrity of the supplied records. It does not independently observe the target system. If the target's state is consequential, report what was read, which resource and version it covered, and any gap that leaves the result unknown.
