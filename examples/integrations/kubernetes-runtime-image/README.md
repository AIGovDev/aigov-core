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

## One command from a clean checkout: inspect the saved result

Run from the repository root with Python 3 (standard library only):

```sh
python3 examples/integrations/kubernetes-runtime-image/verify_sample.py
```

This checks internal consistency of [the redacted saved report](sample-report.json)
from [the original hosted job](https://github.com/AIGovDev/aigov-core/actions/runs/50042984844/job/154269980009)
at commit `b7324261b56eaffb580622e95e5bef07119421c4`, with [attestation A](https://github.com/AIGovDev/aigov-core/attestations/82811554)
and [attestation B](https://github.com/AIGovDev/aigov-core/attestations/82811581).
It preserves fixture digests and stage results; approval IDs, Pod UIDs,
container IDs, and raw runtime identifiers are omitted. The projection is not
a signed evidence bundle, and this offline command does not check signatures,
start a cluster, or reproduce a fresh observation.

## Reproduce the full hosted run

The branch-only workflow runs on a matching branch push. A maintainer can
request another attempt of a historic run from its GitHub Actions page.
A hosted rerun executes that run's original commit, not the current branch
head. There is no local recipe for minting GitHub Actions OIDC attestations.

External teams do not need upstream write access for the offline command.
For a fresh hosted proof, use a public fork you control with Actions enabled
and [artifact attestations available](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
Push a reviewable commit changing a file in this example directory to
`feat/kind-observed-oci-manifest-demo` in that fork; the push branch and path
must match the workflow filters. Use the fork's own Actions run, not a fork
pull-request trigger in AIGov. Check that the proof names your fork's workflow,
branch and exact source commit. The resulting provenance is for your fork,
not the upstream attestation. This route was documented, not run against a
new fork; organization Actions policy and runner availability still apply.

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
