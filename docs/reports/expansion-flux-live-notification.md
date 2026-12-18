# Hosted Flux notification and exact revision correlation

## Evaluation gate

- Adds a path-filtered, staging-first PR workflow to exercise the existing Flux mapper against a real Flux v2.10.0 notification. The controller installation manifest is pinned by SHA-256, checkout has read-only repository permission and no persisted credential, and Kind is runner-local and disposable.
- Only a synthetic ConfigMap from the exact public PR commit may be reconciled in the lab workload namespace. The Kustomization uses a namespace-scoped, ConfigMap-limited service account. Notification delivery stays inside the cluster.
- The check obtains source and applied revisions from Kubernetes separately from the received notification, requires the pinned commit, and exercises the mapper with and without a release mapping. Hosted outcomes are not assumed by this report.

## Human approval gate

No production system, external callback URL, real account, real customer data, or cross-repository mutation is involved. No production authorization or independent image attestation is claimed. Existing branch protection applies.
