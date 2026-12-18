# Release evidence integration guides

Connect a release to its supporting evidence without replacing the deployment
controller. Each guide separates what the platform tells you from what the
evidence can substantiate.

| Entry point | Start here | Read the result as |
| --- | --- | --- |
| Argo CD | [Observe a completed sync](argocd-postsync.md) | Controller-reported sync revision; not a pod image digest |
| Flux | [Correlate a reconciliation event](flux-reconciliation.md) | A known source/revision was reported; not independent runtime proof |
| Backstage | [Scaffold evidence ownership](backstage-scaffolder.md) | A starter configuration; not deployed policy |
| GitLab CI | [Proposed verifier component](https://github.com/AIGovDev/aigov-core/pull/611) | Signed export validation; not a promotion decision |

[Where did the evidence stop?](assets/where-did-the-evidence-stop.svg) ·
[AIGov or your own script?](aigov-or-a-script.md) ·
[Integrator changelog](CHANGELOG.md) · [RSS source](releases.xml)

Start with synthetic data. Keep observations, expected values, trusted keys and
deployment authorization separate. Do not copy real customer data or credentials
into sample repositories or CI artifacts.
