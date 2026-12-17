# Verified provenance is not deployment approval

A branch-only GitHub Actions example generates two synthetic builds and
separately signs GitHub artifact attestations for both. The next job verifies
SLSA provenance against each artifact's exact bytes, the repository, expected
signing workflow, source ref and commit, and GitHub-hosted runner requirement.
It then approves **only A** through a separate synthetic Core identity.

The same runner-local target is read before and after each attempt. **B first**
must be declined by Core for approval linkage mismatch, leaving the baseline
bytes unchanged. **A second** must produce the exact approved contents, one
synthetic effect, and a recorded receipt. The demo also verifies the Core
chain and the issued authorization against the provisioned key.

A verification error aborts; it cannot masquerade as the expected B denial.
The build has no production artifact, remote deployment, production key, or
release. This tests what happens in the runner-local fixture; it does not prove
that a third-party production platform applies the same checks.
