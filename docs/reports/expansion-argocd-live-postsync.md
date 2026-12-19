# Hosted Argo CD observation for the synthetic PostSync starter

## Evaluation gate

- Adds a path-filtered, staging-first workflow that installs a checksum-pinned Argo CD 3.6.7 in the GitHub runner's disposable Kind cluster. The repo checkout is read-only without credential persistence; only the exact public PR head and one namespace-scoped, allowlisted synthetic Application are selected.
- The documented PostSync observer consumes controller revision, compares it to the Git commit and independent Application readback, and checks the test ConfigMap. Non-mutating authorization queries check that the hook can read the single named Application, cannot patch it, and cannot read another Application.
- Local source/configuration checks validate entry-point syntax and the readback verifier against synthetic positive/negative data. The real hosted outcome must be determined from that run, not presumed.

## Human approval gate

No real cluster, external integration account, credentials, customer data, or production workload is involved. No end-user artifact identity or signer is attested. Normal branch protections apply.
