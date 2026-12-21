# Public evidence and its limits

Start with the exact report that supports the claim. These are three different observations, not a pooled evaluation.

| Case | Who ran it | What was observed | What it does not establish |
| --- | --- | --- | --- |
| smolagents synthetic ticket | An external contributor, [reproduction report on smolagents #2117](https://github.com/huggingface/smolagents/issues/2117#issuecomment-7838179045) | Three unmodified runs at [`6320513d40`](https://github.com/AIGovDev/aigov-core/tree/6320513d402b48ad6c0ca7ca70a7971bfbff6a79) yielded 0 effects for denial, 1 for the approved change, 0 for the approved no-op. The fixture read final SQLite state separately from the adapter verdict. | The contributor's separate read was mid-run only; the fixture deletes the store at exit. No production validation, adoption or Hugging Face endorsement. |
| Prefect pause and resume | The project, via a local API smoke; see the [five recorded outcomes](../../examples/integrations/prefect/smoke-results.jsonl). | The same reported success accompanied an observed effect, an approved no-op and an unknown readback in three different synthetic cases. The other two cases were not attempted. | Does not use Core, Prefect Cloud or a human approver. Not an independent reproduction. |
| Argo CD PostSync | Project GitHub Actions, [PR #624](https://github.com/AIGovDev/aigov-core/pull/624). | The smoke reconciled a synthetic ConfigMap in disposable Kind, used the existing PostSync observer, and independently read back the result. | A controlled CI setting, not a customer deployment or a guarantee about other workloads. |

## Source correction: protocol versus result

The [independent replication protocol](independent-replication.md) is a set of instructions for verifying a ledger-derived verdict and its audit export from a different pinned revision. It is not the source of the smolagents 0/1/0 observation. For that observation, cite [the external reproduction comment](https://github.com/huggingface/smolagents/issues/2117#issuecomment-7838179045) and the [pinned fixture](https://github.com/AIGovDev/aigov-core/tree/6320513d402b48ad6c0ca7ca70a7971bfbff6a79).
