# Private Helm and operator diagnostics smoke

## Evaluation gate

- [Public CI job 155190621976](https://github.com/AIGovDev/aigov-core/actions/runs/50311491214/job/155190621976) on source revision `c54f0ab88d427180621e3eaa1892f3ef618dab8d` built the Core image, installed the private values overlay in disposable Kind, and verified the expected revision and readiness.
- The observed service was ClusterIP with no external IP or Ingress. The operator starter's real doctor returned OK for the running Core and a separate ephemeral PostgreSQL server. The wrong revision and nonexistent PostgreSQL service each returned a failing status. This confirms reachability of the separate database, not that the Helm runtime uses it.
- The release was uninstalled and the test runner removed the cluster. The job used a reduced test volume, dev runtime settings, and disposable credentials. No customer data or production infrastructure was involved.

## Human approval gate

No external deployment, release promotion, budget change, or production secrets are authorized by this smoke test. The result is not proof of namespace network isolation. Branch protection and review still apply.
