# Synthetic action-effect smoke audit report

Scope: draft PR #605 adds example verifiers and a hosted synthetic smoke workflow. It does not change Core policy, authorization, tenancy, release, or production configuration. The workflow has read-only GitHub permissions and uses a disposable kind cluster and an OCI registry bound to runner loopback only. No customer data or production credentials.

## Evaluation gate

- [Hosted CI run 50146333556](https://github.com/AIGovDev/aigov-core/actions/runs/50146333556), head `0d6a94848f7d80c3bc308c6cc4ac213a4f9e05a9`: both jobs passed. The kind job produced five definite rollout/rollback verdicts and an UNKNOWN for an absent deployment. The OCI job verified a correct attestation and rejected a different subject, a different key, and mutable input. This evidence is for the tested prior head; any new run must be assessed independently.
- Independent local checks: n8n 2.50.15 CLI (three synthetic scenarios), Inspect AI 0.3.298 (eight fixture cases), Kubernetes observer static and CLI fixtures, and pinned public demo archive integrity and signature.
- Limits: this is not a customer pilot, production enforcement test, policy-controller integration, or validation of an external identity or public transparency log. No claim about live customer efficacy.

## Human approval gate

The owner requested completion of the synthetic examples. No human merge, production deployment, security exception, or customer publication approval has been recorded. Keep the pull request in draft until ordinary review and required checks are satisfied. The offline demo trust key is sourced from the existing public synthetic fixture; no allowlist or secret-scan setting is changed.
