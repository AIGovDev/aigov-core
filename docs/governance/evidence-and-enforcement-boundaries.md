# Where should enforcement live?

Put the check where it can control the operation, not where it can only describe it afterwards. A recorded decision, a request to execute and a read of the target state answer different questions.

| Workflow | Place to put the check | What Core can supply | What still needs to happen outside Core |
| --- | --- | --- | --- |
| Agent tool use | In the execution wrapper before calling the registered performer | A ledger-derived decision for a scoped request; see the [smolagents reference](../integrations/smolagents-trusted-execution.md). | The wrapper must control the actual execution path. Independently read the target to establish the effect. Do not infer universal interception. |
| CI or release | At the CI step that allows a particular build or release to proceed | An evidence record and checks that can be consumed in [GitHub Action patterns](../github-action.md). | CI must apply the result to the artifact actually being released. A separate observer is needed to establish what is running. |
| Human approval and resume | Re-check the approved operation where the workflow resumes or immediately before its consequential action | A record of approval and the inputs that supported the decision. | The integration must establish who could approve, what was covered, and whether it is still valid. The local [Prefect example](../../examples/integrations/prefect/README.md) shows separate readback without Core. |

The default runtime is not an intercepting control for all tools. For the currently mounted routes and the distinction between preview and execution, see the [runtime API contract](../runtime-api-contract.md) and [runtime enforcement design](runtime_enforcement_gate.md).

## Moving beyond log-only observation

1. **Keep the logs and traces.** They can explain timeouts, retries and what the tool reported. Retain the correlation reference, not sensitive input or target data, in shared records.
2. **Choose one effect to verify.** Identify the resource, expected transition and observation point. Read the target independently of the executor's return value. A healthy service or successful span is not a substitute.
3. **Record separate outcomes.** Keep approval, attempt, reported response and observed state distinct. Record a verified no-op separately from denied/not attempted. If the read is missing or inconclusive, report unknown.
4. **Only then decide whether to enforce.** For a consequential operation, put the authorization check on the operation's execution path. Check that the applicable decision covers the operation being attempted; retain the observer to verify what actually changed.

See [What does this evidence prove?](../evidence-limits.md) for examples and the trust limits of an audit export.
