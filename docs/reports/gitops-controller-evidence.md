# What Flux and Argo CD observations establish

This comparison is based on two successful GitHub-hosted CI jobs. Each created a disposable Kind cluster and reconciled a synthetic ConfigMap from the exact public PR revision. “Separate read-back” below means that CI queried Kubernetes separately from the event or hook output. It does not mean that Kubernetes status is independent of the controllers that populate it.

| Question | Flux 2.10.0 | Argo CD 3.6.7 |
| --- | --- | --- |
| What did the controller report? | A real notification-controller HTTP delivery carried an informational kustomize-controller event. The existing observer correlated it to `synthetic-release-fixture` using an explicit revision-to-release mapping. | The existing PostSync observer emitted `CONTROLLER_REPORTED_REVISION` with the exact PR commit. CI also checked that the PostSync job completed. |
| What did CI read separately? | The GitRepository artifact revision and Kustomization last applied revision matched each other and the expected commit; the ConfigMap contained the expected synthetic value. | The Application was synced with a successful operation; its sync and operation-result revisions matched the expected commit. The ConfigMap contained the expected synthetic value. |
| What additional condition was checked? | The same delivered event returned `UNKNOWN` (`unmapped_revision`) when the release mapping was removed. | Authorization queries allowed the observer to get its named Application but denied patching it or reading another Application. |
| What does it not establish? | The notification alone does not establish a release identity or prove a workload changed. | Successful PostSync and a matching revision are observations, not attestation of an image, artifact, or signer. |

**Practical takeaway:** retain the controller observation, the evidence that correlates it to the intended revision or release, and the separately read workload state as distinct records. If correlation is missing, report that uncertainty rather than treating a real event as proof of the intended release.

These are results for one synthetic workload per controller on a short-lived test cluster. They do not establish production delivery, rollback or exactly-once behavior, artifact identity, or a general security guarantee.

- Flux: [PR #622](https://github.com/AIGovDev/aigov-core/pull/622) · [passing hosted job](https://github.com/AIGovDev/aigov-core/actions/runs/50337764939/job/155281940621) · [fixture notes](expansion-flux-live-notification.md).
- Argo CD: [PR #624](https://github.com/AIGovDev/aigov-core/pull/624) · [passing hosted job](https://github.com/AIGovDev/aigov-core/actions/runs/50341565427/job/155295206807) · [fixture notes](expansion-argocd-live-postsync.md).


## Evaluation gate
The linked hosted jobs provide the synthetic controller observations described above. They do not establish production guarantees. CI for this documentation revision must pass before integration.

## Human approval gate
Pending repository review; no human approval is asserted by this report.
