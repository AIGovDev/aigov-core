# A readable audit ZIP is not a verified execution record

An AI agent can generate a convincing summary of an operation and a downloadable record. A ZIP reader can open that record. Neither observation establishes that the record matches the evidence an auditor expected.

A useful verification interface needs to distinguish at least three questions:

- **Integrity:** do the bytes match the declared manifest and the expected chain?
- **Authority:** does the signature verify under the expected issuer and independently selected trust key?
- **Replay:** does the evidence reconstruct the claimed governance state?

To make the distinction concrete, the [offline verifier challenge](../../benchmarks/offline-verifier-challenge/README.md) calls the same Rust binary used for signed audit bundle verification. No inference API is involved.

The experiment compares one intact archive with three controlled changes: require a different issuer, add whitespace to the export JSON without updating the manifest, and remove the export file. All four ZIPs should remain readable. Only the intact record should be accepted by the verifier. These are **expected outcomes**, not a claim that the new challenge has already passed CI.

Try the [documented command](../../benchmarks/offline-verifier-challenge/README.md#reproduce) to produce a JSON report. The output preserves observed verification stages and distinguishes an intentional rejection from infrastructure failure. A framework or CI maintainer can consume that report without treating a generic successful ZIP parse as audit evidence.

For an execution-side example, run the [Core-backed smolagents demonstration](../../examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration). That example uses scripted proposals and synthetic effects, not real business actions.

The public fixture uses a fixed test signing seed. It cannot establish security against an adversary with the private key. Neither the challenge nor the demonstration proves that all external effects were captured or that an organization meets any legal requirement.

Independent replications, including failures, are welcome at [issue #598](https://github.com/AIGovDev/aigov-core/issues/598). Include the exact tested commit, platform and output. Please use synthetic examples only.