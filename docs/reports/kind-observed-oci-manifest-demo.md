# Kubernetes runtime image observation fixture

## Evaluation gate

- Added one branch-only disposable CI integration. A/B are actual runner-local OCI images with content-addressed single-platform manifests, not pushed outside the runner and not accompanied by separate build attestations.
- A real Core signed authorization and ledger verify an approval bound to the exact digest for A. Actual running image observation is separate from build integrity and synthetic approval.
- The report-only observer requires fresh Pod identity and ready named container state, and fails closed to UNKNOWN when the runtime digest cannot be read or normalized unambiguously. Tested locally with six resolver fixture cases. Live kind outcome is determined by the hosted run, not this report.

## Human approval gate

No real workload, credential, policy change, registry publication, admission control, or external deployment is authorized. A/B run only inside ephemeral kind. No Core executable tool is invoked. Normal CI and review apply.
