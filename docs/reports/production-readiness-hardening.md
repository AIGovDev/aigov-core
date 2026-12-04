# Production readiness hardening

## Scope and baseline

This report tracks the production-readiness items in PR #537. During refresh, the branch was updated with `staging` at `447a7504f2a733f228336a1841c4e1992ee51b0a`, which already contains PR #551's canonical PostgreSQL ledger primitive and multi-host design. The duplicate `transactional_ledger` implementation and duplicate migration series from the old PR branch were removed; follow-on tests now exercise `pg_ledger`.

## Acceptance status

| Criterion | Status | Evidence and remaining work |
| --- | --- | --- |
| Retain measured Rust results and environment metadata | Current run durably archived | Raw JSON/JSONL and environment metadata from run 46269839501 are committed under `docs/evidence/benchmarks/pr537-2026-11-29/`, with provenance and digests. The measurements are synthetic CI results for the GitHub merge commit `d277874…`, not production capacity; future workflow runs still have 90-day artifact retention unless separately archived. |
| Measure HTTP and PostgreSQL workloads with correctness assertions | Partial | The HTTP harness exercises the current HTTP service and verifies retrieved event IDs; its ledger remains filesystem-backed. The separate PostgreSQL benchmark exercises `pg_ledger`, verifies the chain after each repetition, and writes raw per-event latency samples. The refreshed workflow must pass before new numbers are reported. |
| Audit multi-host storage and authorization before topology changes | Open in #537; implementation proposed in PR #553 | PR #553 is merged into staging (merge commit c43c1cb). This branch now contains it: the merge of staging resolved the conflicts recorded in the merge commit. Chart default stays one replica; the opt-in path (PostgreSQL backend, no ledger volume) is the one #553 validates and is an owner decision to keep or restrict (see the checklist). |
| Verify replay, policy changes, crash recovery, and partitions | Primitive coverage present; HTTP/distributed gate open in #537 | #537 has PostgreSQL primitive tests for concurrency, retries, anchors, policy refusal, and transaction rollback. Separate-Core HTTP, partition, failover, and recovery scenarios are present on the separate #553 branch; they are not a passing exact-head check for this PR. |
| Verify independent clean builds with exact artifact digests | Workflow exists; exact refreshed head pending | Two independent clean CI builders compare binary, toolchain, and revision. It passed on the earlier head `3cdbb4593af26df3483c972b1bd484fac116f343`; rerun on the refreshed head is required. |
| Audit offline verification and cross-organization trust | Partial | Offline checkpoint verification and Ed25519 attestation tests cover tampering, scope, continuity, and caller-provisioned trust anchors. Input and record-count limits are enforced. Trust-anchor provisioning/rotation and independent identity verification remain out of scope. |
| Formalize invariants and test model assumptions | Shared executable scenario added; refinement open | A single JSON approval/retry scenario now supplies identifiers to the PostgreSQL regression test and generated TLC constants. The model and Rust test check the same scenario inputs, but this remains executable traceability, not proof that Rust refines TLA+. |
| Validate Kubernetes and keep unsupported multi-replica disabled | Cluster installation workflow added; exact-head result pending | CI now builds the runtime image, loads it into kind, installs the Helm release, waits for rollout, and probes `/health` and `/ready`. This has not yet passed on the updated PR head. The single-replica guard remains. |

## Security boundaries

- Database row locks only protect operations that use the anchored append API. They do not make the current HTTP service multi-host safe while HTTP authorization remains on the filesystem ledger.
- The caller must verify the policy document and registry event log before passing their revision/digest/head as `Pins` to `pg_ledger::append` (formerly `append_anchored`, superseded by the pins design merged from PR #553). The database anchor check rejects stale or substituted snapshots; it does not authenticate an external signer by itself.
- Approval revocation and binding to the exact tool/action/arguments are not implemented in `pg_ledger`.
- Importing existing JSONL ledgers into PostgreSQL, switching readers and writers together, and rollback/export procedures are not implemented.
- A database administrator with authority to rewrite the ledger and anchors can recompute a hash chain. Hash-chain consistency does not prove factual truth, signer identity, action occurrence, or regulatory compliance.
- External side effects cannot be made exactly-once by the ledger. Existing reservation and reconciliation semantics remain necessary.
- No independent external security audit has been completed.

## Bounded TLA+ to implementation traceability

This is a review map, not a refinement proof. The model intentionally excludes policy verification, registry signature validation, HTTP request parsing, external side effects, failover, and authorization-key lifecycle.

| Model state/action or invariant | Rust/PostgreSQL implementation | Regression coverage | Remaining gap |
| --- | --- | --- | --- |
| `issued` / `Issue(t,a)` | A `human_approved` event in `ledger_events`, scoped by `tenant_id` and `event_id`; `append_in_transaction` checks that the approval exists before consumption. | `one_approval_authorizes_once_across_four_hosts`; `an_approval_that_is_not_recorded_is_refused`; cross-tenant approval test. | The HTTP lifecycle still uses JSONL and does not call this transaction path. |
| `consumed` / `Commit(t,a,d)` | Unique `(tenant_id, approval_event_id)` in `approval_consumptions`, inserted in the same SQL transaction before the consequential event and authorization row. | `one_approval_authorizes_once_across_four_hosts`; `a_signing_refusal_records_nothing_and_consumes_nothing`; backend-termination regression. | Approval revocation and exact tool/argument binding are not represented by this schema/model. |
| `ledger` and `Atomic` | `ledger_events`, `ledger_heads`, `issued_authorizations`; `append_in_transaction` commits only after all writes succeed. | retry/lost-response, chain verification, signing-refusal, backend-termination tests. | Database restore and cross-region failover semantics need separate verification. |
| `TypeOK` and `Authorized` | Composite tenant keys and foreign keys in migration `0005_pg_ledger.sql`; approval lookup always includes tenant. | cross-tenant approval refusal; concurrent tenant-scoped append tests. | Tenant isolation through the full HTTP route and export/read path is not proven by these primitive tests. |
| `SingleUse` | Unique consumption row prevents a second commit for the same tenant-scoped approval. | 16 concurrent calls across four pools yield one authorized append and 15 refusals. | Tests exercise independent pools in one process and database, not separate Core hosts under partition. |

The former model-level `UniqueDecision` condition was removed because the implementation has no matching constraint; keeping it would have made the model stricter than the code and obscured the refinement gap. The shared fixture at `formal/approval-ledger-scenario.json` is consumed by `rust/tests/pg_ledger_pg.rs` and `scripts/render_approval_ledger_tlc.py`; the latter supplies the finite TLC constants used in CI. That shared input strengthens reproducibility but does not establish behavioral equivalence.

## Historical benchmark evidence

These results were produced on earlier CI revisions and must not be represented as results for the refreshed PR head.

- [Rust ledger verifier artifact](https://github.com/AIGovDev/aigov-core/actions/runs/46001276269/artifacts/15197913252): Linux x86_64, four available CPUs, rustc 1.100.0, release, five samples per scenario. Valid ledger median/p95: 1,000 records 1.476377/1.566333 ms; 10,000 records 14.155981/14.760070 ms; 100,000 records 161.971001/172.002926 ms. All twelve valid/corrupted cases returned the expected result.
- [HTTP artifact](https://github.com/AIGovDev/aigov-core/actions/runs/46001276088/artifacts/15199205619): 100 events, four workers, 593.0236 events/s, median 5.7956935 ms, p95 7.045532 ms, p99 10.065706 ms. Event IDs and the 100-record offline file ledger verified.

These are single-run synthetic results, not production capacity or comparative claims. The HTTP benchmark used the filesystem ledger; it did not measure PostgreSQL-backed HTTP throughput or multi-host scaling.

## Evaluation gate

This increment adds a kind cluster install and live health/readiness probes, durable archival of the available benchmark raw files, and a shared JSON scenario exercised by Rust and TLC. The current editing environment has no Cargo, rustfmt, Helm, kind, or Docker executable, so Rust compilation and actual cluster installation require CI. The two modified workflow YAML files parse, the scenario generator runs, JSON parses, and `git diff --check` passes. No exact-head CI result is claimed until the workflows complete.

The broader production gates in this report remain open. Passing local tests does not make the PostgreSQL primitive production multi-host authorization, and earlier benchmark data is not evidence for this refreshed head.

## Human approval gate

Keep PR #537 in draft. Do not merge it or enable multiple replicas until maintainers review the exact-head CI results and the release gates above are closed or the scope is explicitly narrowed. No independent external security audit has been completed.

## Release gates

1. Pass exact-head CI, including the kind chart installation, PostgreSQL tests, and the generated TLC scenario.
2. Review and consolidate the HTTP PostgreSQL implementation currently proposed in separate PR #553; until then, #537 does not wire the lifecycle.
3. Run the independent-Core, failure, policy/key concurrency, network partition, failover, and recovery tests from #553 against the exact code that will be merged.
4. Resolve approval revocation and exact tool/argument binding, and review the documented import/cutover behavior before enabling multi-host authorization.
5. Extend the model/code relation with an explicit refinement argument and independent review; the shared scenario alone is not a proof.
6. Keep subsequent benchmark run data in a durable versioned archive as well; this commit archives the current run only.

PR #537 remains a draft. Do not enable multi-replica deployment or merge until the applicable release gates pass and maintainers review the exact head.
