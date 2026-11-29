# Production readiness hardening

## Scope and baseline

This report tracks the production-readiness items in PR #537. During refresh, the branch was updated with `staging` at `447a7504f2a733f228336a1841c4e1992ee51b0a`, which already contains PR #551's canonical PostgreSQL ledger primitive and multi-host design. The duplicate `transactional_ledger` implementation and duplicate migration series from the old PR branch were removed; follow-on tests now exercise `pg_ledger`.

## Acceptance status

| Criterion | Status | Evidence and remaining work |
| --- | --- | --- |
| Retain measured Rust results and environment metadata | Partial | Historical Rust verifier results are linked below. CI will retain PostgreSQL and HTTP benchmark logs with toolchain, platform, and PostgreSQL metadata. The new workflow has not yet run on this refreshed head; historical artifacts expire. Repeat runs and durable result retention remain open. |
| Measure HTTP and PostgreSQL workloads with correctness assertions | Partial | The HTTP harness uses a disposable loopback Core and verifies ledger event IDs. The PostgreSQL benchmark uses the existing database-authoritative `pg_ledger` append path, verifies the resulting chain, and records raw output. The refreshed workflow must pass before new numbers are reported. |
| Audit multi-host storage and authorization before topology changes | Design and anchor primitive present; end-to-end implementation open | The canonical architecture documents host-local state, lock order, transaction semantics, and failure cases. `append_anchored` checks the caller's policy revision/digest and registry sequence/head against PostgreSQL anchors while holding shared row locks through policy evaluation and append. HTTP authorization still uses the filesystem ledger and is not wired to this primitive. Keep one replica. |
| Verify replay, policy changes, crash recovery, and partitions | Partial | PostgreSQL tests cover concurrent appends, duplicate event IDs, one-time approval use, cross-tenant refusal, backend termination, stale policy/registry snapshots, missing anchors, policy refusal, and policy-update lock ordering. Separate-host failover/partition tests, registry-update lock ordering, and end-to-end HTTP authorization are not complete. |
| Verify independent clean builds with exact artifact digests | Workflow exists; exact refreshed head pending | Two independent clean CI builders compare binary, toolchain, and revision. It passed on the earlier head `3cdbb4593af26df3483c972b1bd484fac116f343`; rerun on the refreshed head is required. |
| Audit offline verification and cross-organization trust | Partial | Offline checkpoint verification and Ed25519 attestation tests cover tampering, scope, continuity, and caller-provisioned trust anchors. Input and record-count limits are enforced. Trust-anchor provisioning/rotation and independent identity verification remain out of scope. |
| Formalize invariants and test model assumptions | Bounded model exists; refinement open | TLC checks a finite approval-consumption model. There is no proof that the Rust/PostgreSQL implementation refines that model. |
| Validate Kubernetes and keep unsupported multi-replica disabled | Guard present; chart validation pending | The Helm template rejects replica counts other than one and uses `Recreate`. Chart rendering and installation still need validation. |

## Security boundaries

- Database row locks only protect operations that use the anchored append API. They do not make the current HTTP service multi-host safe while HTTP authorization remains on the filesystem ledger.
- The caller must verify the policy document and registry event log before passing their revision/digest/head to `append_anchored`. The database anchor check rejects stale or substituted snapshots; it does not authenticate an external signer by itself.
- Approval revocation and binding to the exact tool/action/arguments are not implemented in `pg_ledger`.
- Importing existing JSONL ledgers into PostgreSQL, switching readers and writers together, and rollback/export procedures are not implemented.
- A database administrator with authority to rewrite the ledger and anchors can recompute a hash chain. Hash-chain consistency does not prove factual truth, signer identity, action occurrence, or regulatory compliance.
- External side effects cannot be made exactly-once by the ledger. Existing reservation and reconciliation semantics remain necessary.
- No independent external security audit has been completed.

## Historical benchmark evidence

These results were produced on earlier CI revisions and must not be represented as results for the refreshed PR head.

- [Rust ledger verifier artifact](https://github.com/AIGovDev/aigov-core/actions/runs/46001276269/artifacts/15197913252): Linux x86_64, four available CPUs, rustc 1.100.0, release, five samples per scenario. Valid ledger median/p95: 1,000 records 1.476377/1.566333 ms; 10,000 records 14.155981/14.760070 ms; 100,000 records 161.971001/172.002926 ms. All twelve valid/corrupted cases returned the expected result.
- [HTTP artifact](https://github.com/AIGovDev/aigov-core/actions/runs/46001276088/artifacts/15199205619): 100 events, four workers, 593.0236 events/s, median 5.7956935 ms, p95 7.045532 ms, p99 10.065706 ms. Event IDs and the 100-record offline file ledger verified.

These are single-run synthetic results, not production capacity or comparative claims. The HTTP benchmark used the filesystem ledger; it did not measure PostgreSQL-backed HTTP throughput or multi-host scaling.

## Evaluation gate

Local validation on the refreshed branch passed Rust `cargo test --locked --all-targets` (PostgreSQL-only tests remained ignored without a local service), the full Python suite (1,341 passed, 108 skipped), the crash-consistency gate (9 passed), the release fault-absence check, changed-file Rust formatting, focused Ruff checks, workflow YAML parsing, and `git diff --check`. PostgreSQL anchor and throughput integration tests are configured to run in the exact-head GitHub Actions workflow. No results from that workflow are claimed until it completes successfully.

The broader production gates in this report remain open. Passing local tests does not make the PostgreSQL primitive production multi-host authorization, and earlier benchmark data is not evidence for this refreshed head.

## Human approval gate

Keep PR #537 in draft. Do not merge it or enable multiple replicas until maintainers review the exact-head CI results and the release gates above are closed or the scope is explicitly narrowed. No independent external security audit has been completed.

## Release gates

1. Run exact-head CI, including all PostgreSQL tests and retained benchmark artifacts.
2. Wire the database ledger and anchor checks into HTTP authorization, policy/registry reads, verification, and exports—or keep the feature explicitly experimental and single-host.
3. Add exact approval revocation and tool/argument binding; define safe import and cutover from existing JSONL evidence.
4. Test independent Core processes on separate hosts and filesystems under policy/key changes, crash points, database restart, failover, and network partition.
5. Validate the Helm chart, repeat benchmarks, retain the raw data durably, and establish code-to-model traceability.

PR #537 remains a draft. Do not enable multi-replica deployment or merge until the applicable release gates pass and maintainers review the exact head.
