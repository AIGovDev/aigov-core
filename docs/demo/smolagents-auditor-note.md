# smolagents synthetic ticket control: auditor note

**Question.** Does an approved tool call establish that a synthetic support ticket changed state? In this example, no. The first approved call resolves the ticket; the second approved call runs and leaves it resolved.

| Scenario | Authorization | SQLite state | Committed changes |
| --- | --- | --- | ---: |
| Denied | Write not approved | `pending` → `pending` | 0 |
| Approved | Write approved | `pending` → `resolved` | 1 |
| Approved no-op | Write approved | `resolved` → `resolved` | 0 |

## Which artifact supports which claim?

| Claim | Evidence to inspect | Limit |
| --- | --- | --- |
| The registered execution path has traceable authorization evidence. | `audit-export.json` together with the signed authorizations and receipts in `execution-trace.json`; follow the [offline verifier instructions](../../examples/integrations/huggingface/README.md#render-or-verify-the-artifacts) with the expected key from a separately trusted channel. | Verification checks the evidence and its binding to the exported run; a key taken only from the trace is not a trust anchor. It does not certify the underlying world state. |
| The synthetic ticket changed once across two approved calls. | `execution-trace.json` → `ticket_controls`: the fixture records the before/after state and the effect-count delta from direct SQLite reads, separately from the adapter verdict. See [Inspect the result](../../examples/integrations/huggingface/README.md#inspect-the-result). | The SQLite store is temporary and deleted on exit. The recorded observations are not an independently retained database snapshot. |
| An external community member repeated this exact fixture. | [Public reproduction by `hummbl-dev`](https://github.com/huggingface/smolagents/issues/2117#issuecomment-7838179045), [pinned source `6320513d40`](https://github.com/AIGovDev/aigov-core/tree/6320513d402b48ad6c0ca7ca70a7971bfbff6a79), and the [pinned CI run](https://github.com/AIGovDev/aigov-core/actions/runs/50006370071). | The reproducer reported three identical runs using smolagents 1.26.0, Python 3.14.8 and PostgreSQL 18.7. They observed the store externally mid-run; final state came from the fixture's SQLite oracle, not a separate post-run database read. |

**Scope.** This is a deterministic synthetic scenario with a real smolagents `ToolCallingAgent` and Core, not a production audit, evidence of legal compliance, a certification, or an endorsement by Hugging Face. The adapter applies to registered wrapped calls only. No real tickets, external services, or production records were touched.
