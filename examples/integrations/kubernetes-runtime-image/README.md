# Report an observed Kubernetes image digest

This is report-only, not an admission control. A branch-scoped build job
packages two actual single-platform OCI fixtures and obtains separate,
genuine GitHub SLSA attestations for each **raw manifest file**. The second
job has no OIDC or attestation-write permission. It independently verifies
each signature, exact manifest bytes, signer workflow, source repository,
source ref and commit, and GitHub-hosted runner. It checks the verified
statement's SHA-256 subject against the manifest bytes, validates the referenced
config/layer digests and verifies the identical immutable manifest served by
a disposable, loopback-only registry. There is no remote registry push,
nor a claim about a remotely pushed OCI envelope.

A synthetic Core approval binds the exact digest for A. Core signed input
binding and its ledger are independently checked. No Core tool runs. Two
fresh disposable Pods run through ordinary Kubernetes; a third is intentionally
held unscheduled. Named running ready container status plus fresh Pod UID
reports MATCH for A, MISMATCH for B, and UNKNOWN without real observation.
Provenance remains independently verified for B and in the held A case.
Pod spec is not accepted as observed state. Verification or integrity errors
abort and cannot become MISMATCH or UNKNOWN.

## Reproduce

See the [branch-only workflow](../../../.github/workflows/kind-runtime-image-observation.yml)
for the exact commands and pinned setup. The entry points are:

1. Compile the static `probe.go`; run `python3 prepare_fixture.py --probe /tmp/probe --output fixtures`.
2. From GitHub Actions, generate and upload a GitHub SLSA attestation separately
   for `fixtures/a/manifest.json` and `fixtures/b/manifest.json`.
3. With the disposable kind cluster, loopback registry and Core binary,
   run `python3 run_demo.py --fixtures fixtures --binary … --database-url … --repo … --signer-workflow … --source-ref … --source-sha …`.
   The workflow defines the required options precisely.

The hosted compare job prints a single report and uploads it as
`provenance-to-running-oci-manifest` (one-day retention). Do not target a
real cluster. The fixture does not establish support for arbitrary runtimes,
multi-arch index normalization, trust roots, or production workload admission.
