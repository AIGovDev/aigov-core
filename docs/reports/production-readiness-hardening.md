# Production readiness hardening

Baseline: `be28b0dd231f980d105a93d76ee2db2f1f7cbd6a`.

## Existing capabilities and gaps

- `benchmarks/ledger-verification/README.md`: actual Rust file verifier benchmark; timing results not yet published.
- `scripts/distributed_benchmark.py`: concurrent executor-store benchmark using stand-in Core and side effects; not production HTTP throughput.
- `deployments/kubernetes/README.md`: single replica with RWO volume; not HA.
- `docs/trust/cross-organization-attestation.md`: documented trust exchange model; implementation coverage requires further audit.
- `docs/evidence/release-candidate/reproducibility.md`: previous clean builds differ; no independent clean-builder confirmation.

## Acceptance criteria

| Criterion | Status on the inspected PR head | Evidence and remaining work |
| --- | --- | --- |
| Retain measured Rust results and environment metadata | Partial | CI artifact records measurements and toolchain metadata, but artifact retention is finite. Repeated runs and permanent raw-result retention remain open. |
| Measure real HTTP and PostgreSQL workloads with correctness assertions | Partial | The HTTP benchmark drives a disposable Core and verifies ledger contents. An ignored PostgreSQL test measures the transactional ledger and asserts the final chain; its output was not yet retained as an artifact. The workflow change in this PR now captures that test log and environment metadata. |
| Audit multi-host storage and authorization before topology changes | Design review recorded; implementation open | The design doc identifies file-ledger divergence and says PostgreSQL configuration does not relocate the authoritative ledger. Helm remains single replica with Recreate rollout. The PostgreSQL primitive is experimental and not wired into HTTP authorization. |
| Verify replay, policy races, crash recovery and partitions | Partial | PostgreSQL tests cover concurrent writers, conflicting replay, single-use approval reservation, and rollback after backend termination. Policy/key revision races and partition/failover behavior are not covered. |
| Verify independent clean builds with exact artifact digests | Verified in CI on the inspected head | The reproducible-build workflow compares two clean independent runners and passed at `3cdbb4593af26df3483c972b1bd484fac116f343`; rerun after this change. |
| Audit offline verification and cross-organization trust | Partial | Offline checkpoint and Ed25519 attestation tests cover tampering, scope, and caller-provided trust anchors. Trust-anchor provisioning/rotation and external identity verification remain out of scope. The offline verifier now has bounded input and malformed-shape regression tests. |
| Formalize invariants and test model assumptions | Bounded model exists; refinement open | TLC passes for the finite ApprovalLedger model. The model is not a proof that the Rust/PostgreSQL implementation refines it. |
| Validate Kubernetes and keep unsupported multi-replica disabled | Guard present; chart validation open | Helm template rejects replica counts other than one and uses Recreate. A chart-render/install validation job is still needed. |

## Evaluation gate

This PR contains an experimental PostgreSQL ledger primitive, offline verification and attestation utilities, bounded TLA+ invariants, benchmark harnesses, and deployment safeguards. It does not provide production multi-host authorization or HA. The latest completed CI was green on the original PR head; exact-head CI must pass again after the current changes.

## Human approval gate

Draft only. Maintainer approval required before merge. External audit and paid services are outside this PR.


## Measured benchmark evidence (2026-11-27)

CI PR head 61b8e355f8666cde2b96f5e98b1f2186d5e0a659; checked-out merge revision reported by both artifacts: be9b34514a6c81663250c63f4e9a2d9ca271244d.

- [Rust raw measurements](https://github.com/AIGovDev/aigov-core/actions/runs/46001276269/artifacts/15197913252): Linux x86_64, four available CPUs, rustc 1.100.0, release, five samples per scenario. Valid ledger median/p95 in ms: 1,000 records 1.476377/1.566333; 10,000 records 14.155981/14.760070; 100,000 records 161.971001/172.002926. All twelve valid/corrupted scenarios returned the expected result.
- [HTTP raw measurements](https://github.com/AIGovDev/aigov-core/actions/runs/46001276088/artifacts/15199205619): 100 events, four workers, 593.0236 events/s, median 5.7956935 ms, p95 7.045532 ms, p99 10.065706 ms. All event IDs retrieved; offline file ledger verification reported 100 records and success.

These are single-run synthetic measurements, not production capacity or comparative claims. The HTTP service uses a file ledger with PostgreSQL configured separately; these figures do not establish transactional PostgreSQL ledger throughput or multi-host scaling. Artifact retention is finite; permanent raw evidence and repeated measurements remain pending. They were produced on an earlier workflow run and must not be presented as measurements for the current PR head.

## Security limitations and release blockers

- `transactional_ledger` is a storage prototype. HTTP policy evaluation, authorization issuance, approval validation, side-effect reservation, and ledger commit are not yet one authoritative transaction.
- No multi-host or HA guarantee is made. PostgreSQL availability, failover, network partition and cross-process recovery have not been validated as a complete Core deployment.
- The TLA+ model covers abstract issue/consume/append state only; there is no code-to-model refinement proof.
- Checkpoint verification establishes consistency with a supplied checkpoint. It does not establish factual truth, signer identity, action occurrence, or regulatory compliance. Attestation identity depends on trust anchors provisioned out of band.
- Policy/key revision races, Kubernetes rendering/install tests, repeated benchmark samples, and an independent external security review remain open.
- The offline verifier now rejects malformed record shapes and bounds each line, total input size, and declared record count. These are local verification limits, not protection against all resource exhaustion in every downstream consumer.
