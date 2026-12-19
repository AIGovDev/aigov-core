# GitHub-attested synthetic promotion demo

## Evaluation gate

- Scope: isolated push workflow on the named demo branch; no production deployment or release. No changes to Core routes, policy, trust roots, executor semantics or existing workflow triggers.
- The provenance job creates two synthetic files and requests separate GitHub attestations. The second job has read-only GitHub permissions, requires independent verification of both artifact digests and signer/source identity, then checks live Core verdicts, a runner-local target, an execution receipt and audit evidence. Provenance failures abort.
- Execution evidence and limitations are recorded by the workflow itself; this report does not count unavailable attestations, simulated returns or an unexecuted CI run as successful.

## Human approval gate

The approver is a separate, synthetic Core identity and signs off only on the exact artifact digest in the fixture. The workflow never accesses a real deployment target or customer data. No production authorization or maintainer review is implied.
