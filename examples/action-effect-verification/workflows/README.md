# n8n and staging GitHub Actions examples

## n8n
Import `n8n-ticket-effect-verification.json` from file, run manually, and inspect **Compare observed ticket state with requested state**. No credentials or external calls. The fixture store is distinct from the claimed result but fully synthetic. The exact Code node logic passed in Node, and n8n 2.50.15 CLI imported the workflow and executed all three cases: BLOCKED_NO_EFFECT, MISMATCH, MATCH.

## GitHub Actions
In a staging repository place the two files at `.github/workflows/aigov-observe-staging.yml` and `tools/observe-release.py`. A trusted caller runs this reusable workflow after its own deployment and passes an approved platform manifest digest (not OCI index/config digest). The job does not deploy or authenticate approval. Use an isolated staging-only runner with Python and kubectl, restrict to trusted workflow refs and the named namespace, and grant get Deployments and list Pods/ReplicaSets only. Review and pin action references per organizational policy. Do not execute untrusted PR code on the runner.

The report captures one Kubernetes API observation, not runtime attestation or continuous proof. Unknown is not success. The observer ran in a disposable kind cluster in [hosted CI](https://github.com/AIGovDev/aigov-core/actions/runs/50146840861); the nested self-hosted reusable workflow itself was not run.

Enable the example only for a runtime where repository-qualified image IDs have been verified to represent platform manifest digests. The sample recognizes that string shape; it does not independently resolve digest type from an unvalidated runtime.
