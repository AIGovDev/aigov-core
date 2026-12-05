# Integration report: consolidated (2026-12-04)

One report for the consolidated integration pull request. It preserves the full text of every report that the integrated branches
carried (listed below in order), so that one artefact-bound run id covers the change set. No evidence was removed; each section
is the source report verbatim with its top-level title demoted.

Sources: ci-remediation-2026-12-03.md, cla-first-party-fetch-2026-12-04.md, post-merge-553-validation-2026-12-03.md, production-readiness-hardening.md, release-0.4.0-rc.1-integration-2026-12-04.md

## Final state

- Code head verified for the integration: see the checklist 'Exact HEAD' section.
- Merge order and expected heads: docs/release/integration-sequence-2026-12-04.md.
- Owner decisions and external blockers: docs/release/enterprise-readiness-2026-12-03.md.

## Evaluation gate

Passes for the integrated internal scope when the runs on the exact integration head succeed (release validation, Python and Rust suites, compliance in pull_request mode, CLA v2 agreement status, release artifacts rebuilt against that head). Enterprise items that need external action remain open and are not claimed here.

## Human approval gate

Not approved for production by this report. Merges into staging and any release tag need the owner's explicit approval, recorded in the merge sequence document.

---

## Source report: ci-remediation-2026-12-03.md

### CI remediation report (2026-12-03)

Scope: the approved subset of the CI/CD engineering audit, on branch `ci/remediation-phase1`. PR #537 is not modified.

## Changes that affect gates

- `python-smoke` (required) has no path filter, so it always reports.
- The compliance change-flag gate fails on a broken diff instead of treating it as "no core changes". A negative-control test
  (`scripts/ci/test_compliance_change_flags.py`, four scenarios) runs before the gate. Against the original step, the failed-diff
  scenario reproduces the defect; the fixed step passes all four.
- Expressions that carry branch names, the actor and the PR author pass through `env:` instead of inline shell.
- The PostgreSQL integration skip check reads JUnit reports and fails on no tests collected, any skipped test, or any failure.

## Changes to cost and scheduling

- The release Core is built once in `agent-reference` and digest-verified by its consumers. Release, attestation and reproducibility
  builds still build from source.
- The Rust cache is restored on the portable PR build only.
- The stress workflow runs daily; its PR trigger is kept for the isolation components.
- Formal TLC runs on PRs only for changes to authorization, fencing, durability and ledger files, or to the formal models.
- The adoption-metrics workflow is kept out of the engineering workflow directory (`ops/github-workflows/`).

## Not changed

Rulesets, branch protection, the CLA workflows, and `main` are unchanged. The proposals for those are in `docs/ci/proposed-admin-changes.md`,
and the cumulative checklist is `docs/ci/ci-remediation-checklist.md`.

## Evaluation gate

- `actionlint`: no findings beyond two shellcheck warnings that already exist on `staging` (same count).
- Compliance change-flag negative controls: four scenarios pass on the fixed step; the original step fails the failed-diff scenario.
- Helm chart validation: 16 cases pass; the mutation check (removing the volume condition from the replica guard) fails two refusals.
- Hosted CI on the PR head is the authority for the gates; the run list is on the pull request.

## Human approval gate

Pending. No approval is claimed by this report. The owner decides the merge. The administrative and security-control changes
(rulesets, the App-based CLA check, required workflows, multi-host PostgreSQL as a required gate, the CLA root cause) are proposals in
`docs/ci/proposed-admin-changes.md` and are not applied.

---

## Source report: cla-first-party-fetch-2026-12-04.md

### CLA v2 first-party protected fetch, and the confirmed startup root cause (2026-12-04)

Scope: PR #564 (`fix/cla-pt-checkout`). Changes the two privileged CLA workflows, the CLA security guard, and the CLA tests.

## Confirmed startup root cause

The exact validation message was obtained from the public run page of `CLA v2 production` (run 47128049485, `pull_request_target`,
`startup_failure`):

> GitHub restricts `pull_request_target` on public repositories by default. To allow the event trigger, configure an Actions policy.

GitHub's documentation describes a default event policy that blocks `pull_request_target` in public repositories. It runs in evaluate
mode and was scheduled for enforcement on 2026-12-02. The repository is public. The last successful `pull_request_target` CLA run was
2026-12-02 21:09 UTC; the first failure was 2026-12-03 12:55 UTC. The earlier hypothesis (the SHA-pinned checkout) is refuted: the pinned
commit is the same commit `@v4` resolved to on the successful run.

So automatic `pull_request_target` execution is blocked by a repository setting that only an administrator can change. No workflow
change can fix that setting. The protected first-party fetch below reduces the privileged surface either way.

## Security comparison: before and after

| Property | Before (actions/checkout, PR #564 first version) | After (first-party fetch) |
|---|---|---|
| Repository identity | implied by `${GITHUB_REPOSITORY}` | constant `AIGovDev/aigov-core`; any other repository refused before any git call |
| Ref | `ref: staging` | `refs/heads/staging` only; no event or input reaches a command |
| Commit | branch tip at checkout time | resolved, fetched by full SHA, and HEAD verified equal to it |
| PR head | never fetched | never fetched (no `refs/pull`, no head ref or SHA in any command) |
| Token in process arguments | the earlier clone passed a basic-auth header in argv | the header is passed only through `GIT_CONFIG_KEY_0`/`GIT_CONFIG_VALUE_0` in the environment of the two network commands |
| Persistent credentials | `persist-credentials: false` (action) | no git configuration written; no credential helper; no remote added; `.git` removed after verification |
| Submodules and hooks | not controlled by the clone | `--no-recurse-submodules`; `core.hooksPath=/dev/null`; empty template; a commit that declares submodules is refused |
| External git configuration | not controlled | `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `credential.helper=` cleared, `protocol.file.allow=never` |
| Failure handling | action failure stops the job | strict shell; every check exits non-zero; no `|| true`, no `continue-on-error` |
| Tracing and logs | not controlled | `set -x` forbidden (guard checks every shell-option form); the token and header are masked |
| Token permissions | job-level `contents: write`, `statuses: write` (unchanged) | unchanged for the enforcement job; the trusted audit keeps `contents: read` and no statuses |
| Third-party code in the privileged job | `actions/checkout` pinned by SHA | none for the fetch; the immutable SHA pins elsewhere are unchanged |

## What the guard now checks

`scripts/check_cla_workflow_security.py` verifies properties, not a particular action. All original assertions that still apply are kept:
triggers, `permissions: {}`, `cancel-in-progress: false`, no PAT, no PR-head interpolation, ephemeral `github.token`, and the
`cla-v2-signatures-global` concurrency group. Any `actions/checkout` step must set `persist-credentials: false`.

## Adversarial and runtime tests

`tests/test_cla_trusted_fetch_security.py` (24 tests, no network, no real credential):

- Guard mutations (13): repository substitution; branch interpolated from the event; PR ref fetch; PR head SHA as an input; token in a
  command line; credential persistence through `git config --global`; remote added; tolerated failure (`|| true`); submodules not refused;
  shell tracing via `set -euxo`; `.git` retained; engine run outside the verified tree; checkout without `persist-credentials: false`;
  missing fetch step; a trusted audit with `statuses: write`.
- Runtime (the real step script under bash, with a recording fake `git`): repository substitution refused before any git call; missing
  token refused; unresolvable branch fails closed; failed fetch fails closed; HEAD mismatch fails closed; a submodule declaration fails
  closed; the token never appears in any git argument or in the output (the `::add-mask::` runner command is excluded from the check);
  the positive path fetches from a local fixture, verifies HEAD, and leaves no git metadata.

## Verification of the agreement gate

Existing engine tests (`tests/test_cla_v2_production.py`, `tests/test_cla_v2_evidence.py`) cover: a verified contributor is approved; an
unsigned contributor is blocked; an API failure posts an `error` status; tampered stored evidence is rejected; a wrong bot identity and a
cross-paired bot identity are not exempt; a concurrent writer must produce a verified winner. All 46 pass with this change.

A `workflow_dispatch` of the enforcement engine on this branch, run in GitHub Actions, published `CLA v2 / agreement` = success on the
PR head `405f7330ae8cf2e9e520823bcd32a40c43e6372a` (run 47378603416). In that run the step "Fetch the protected staging commit
(first-party, fail-closed)" succeeded against the real repository, and the engine step succeeded after it. The earlier run 47142382392
exercised the earlier clone step on the previous head.

## Automatic execution

Automatic `pull_request_target` execution is not fixed by this change. It stays blocked until an administrator configures an Actions
event policy that allows `pull_request_target` for this repository, or the trigger model is changed (see the proposal document in PR
#565). This will be verified only after a `pull_request_target` run starts on the corrected base branch.

## Evaluation gate

- Guard: `python3 scripts/check_cla_workflow_security.py` passes on the current workflows; 13 adversarial mutations are rejected.
- Hosted: the fetch step and the engine step succeed in GitHub Actions (run 47378603416). The automatic `pull_request_target` runs still
  fail at startup because of the repository policy above; that is not a fault in the fetch.
- Tests: 72 CLA tests pass locally (engine, evidence, shadow, presentation, trusted-fetch security).
- `actionlint` on the two privileged workflows: no findings beyond shellcheck warnings that already exist on `staging`.

## Human approval gate

Pending. No approval is claimed by this report. The owner decides:
1. Whether to configure the Actions event policy that allows `pull_request_target` for this repository (an administrator action).
2. Whether to change the trigger model to `workflow_run` (a change on `main`).
3. The status of the branch protection changes in the proposal document, which are not applied here.

---

## Source report: post-merge-553-validation-2026-12-03.md

### Post-merge #553 validation: audit report (2026-12-03)

Scope of this change: the follow-up to PR #553 (merged to `staging` as `c43c1cb`). It contains CI fixes for the `release-validation` workflow, a diagnostic and root-cause fix for the etcd isolation readiness probe, the G15 audit package, the T09 Docker recovery procedure, the T12/T13 infrastructure specification, the release signing procedure, a read-only overlap report for PR #537, and the enterprise readiness evaluation. PR #537 was not modified; PR #553 was not reopened.

## What changed in core paths

- `.github/workflows/release-validation.yml`: the job now runs on a pinned `ubuntu-24.04`, applies the migrations on its empty service database, installs the test dependencies (psycopg, PyNaCl, requests, cryptography, pytest-timeout, smolagents 1.26.0, uv), installs PostgreSQL 16 server binaries and etcd 3.4.30 (SHA-256 verified), builds the release and fault-injection binaries, and sets `AIGOV_POLICY_DIR` to `rust/`.
- `python/tests/test_fencing_isolation_dpv.py`: the readiness probe read `etcdctl` output on stdout only. On the runners, `etcdctl` 3.4.30 writes the `is healthy` verdicts to stderr, so the probe could not succeed there. The probe now reads both streams and requires exit code 0. The 40 s bound, the wait loop and the assertion are unchanged. On failure, the report includes the probe's own output, port owners, process state and the end of each member log.
- `python/tests/pg_readiness.py` is not changed in this PR (it was changed in #553).

## Verification

- `release-validation` on the frozen code head `6574a20`: success. Full Rust suite: passes. Full Python suite: 1718 passed, 79 skipped, 0 failed (run 47142656427).
- Earlier runs on this branch, for the record: 47109596063, 47115435870, 47118644461 failed on environment gaps fixed in the commits listed above; 47122123522, 47130078119 and 47138436110 failed only on the isolation readiness check, whose root cause is above.
- `compliance` on `6574a20` failed at the report gate: this change touches core paths and had no `docs/reports/*.md` change. This report is that change.

## Limits

- The GitHub-hosted runner is not an independently provisioned Linux VM. Passing it is not T12.
- The CLA workflow runs on `6574a20` ended with `startup_failure` without jobs; their files are identical to `staging`. The cause was not determined from the API.

## Owner decisions still open

Docker restart, paid infrastructure, Railway changes, external audit, production signing key, merge of this PR, and the T12/T13 infrastructure. See `docs/release/enterprise-readiness-2026-12-03.md`.

## Evaluation gate

Passes for the internal items in this change: the Rust suite passes and the full Python suite passes on the final code HEAD
(`release-validation`, 1718 passed, 79 skipped, 0 failed on `6574a20`, and the same suite on the final HEAD named in the checklist);
the isolation readiness probe reads both `etcdctl` output streams; the report gate (`make gate`) accepts this report.
Does not pass for the enterprise items, which remain open: T12 (no independently provisioned Linux VM), T13 (no separate hosts),
T14 (staging provenance unverified), G15 (no external audit), L09 (no production signing procedure run; no key), L06 (NO-GO).
CI on the final HEAD is the evidence for the code; it does not establish an independent audit.

## Human approval gate

Not approved for production by this report. Enterprise production stays NO-GO. The owner decides: the Docker restart and its
backups (T09), paid infrastructure for T12 and T13, the Railway position, the external audit, the production signing key, the
merge of this follow-up PR, and the order of integration with PR #537 (see the overlap report). Merging is a separate decision.

---

## Source report: production-readiness-hardening.md

### Production readiness hardening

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

---

## Source report: release-0.4.0-rc.1-integration-2026-12-04.md

### Release candidate 0.4.0-rc.1: integration and validation (2026-12-04)

Scope: the release candidate preparation (version `0.4.0-rc.1` in the Rust crate, its lock files, the Python package, the changelog and the pinned tests) on top of the integrated follow-up work: the CI remediation of PR #565, the compliance contract for the hardened release-promotion predicate, the read-only staging provenance verifier (T14) and the consolidated CI and security findings. Not tagged. Not published. Not deployed.

## What changed in core paths

- `rust/Cargo.toml`, `rust/Cargo.lock`, `python/pyproject.toml`: version `0.4.0-rc.1`. `tests/downstream-consumption/rust-consumer/Cargo.lock`: the path dependency entry updated to the same version so that `--locked` builds pass.
- `python/tests/test_compliance_workflow_contract.py`: the release-promotion predicate is checked in its environment-variable form (audit S-14). The behaviour is unchanged.
- `scripts/staging/verify_staging_provenance.py` with negative-control tests: a read-only verifier of a deployed revision. It contacts no platform.

## Validation

Recorded per run on the integration head; the results in this report are the ones of that head only.

## Evaluation gate

Passes for the release-candidate scope when the runs on this head succeed: the Rust and Python suites, the changelog validator, the version-pinned tests, the compliance contract, the downstream Rust smoke test. Not established by this report: the enterprise requirements that remain blocked (independent audit, separate hosts, staging provenance, production signing, the Docker storage fault). The release candidate does not claim them.

## Human approval gate

Not approved for production. This is a release candidate that is not published or tagged. Tagging, publication and production use require the owner's decision, recorded separately in the owner's acceptance decision for `0.4.0-rc.1`.

---

## Source report: cla-first-party-fetch-2026-12-04.md (PR 564, newer revision)

### CLA v2: root cause, reverted checkout, and App-bound publication (2026-12-04)

Scope: PR #564 (`fix/cla-pt-checkout`). The two privileged CLA workflows are restored to the staging version, which uses the
immutable SHA-pinned `actions/checkout`. The guard and the engine gained the properties below.

## Confirmed startup root cause

The public run page for `CLA v2 production` (run 47128049485, `pull_request_target`, `startup_failure`) gives the validation message:

> GitHub restricts `pull_request_target` on public repositories by default. To allow the event trigger, configure an Actions policy.

GitHub's default event policy blocks `pull_request_target` in public repositories. It was scheduled for enforcement on 2026-12-02.
The repository is public, and it has no Actions policies (`GET /repos/AIGovDev/aigov-core/actions/policies` returns zero). The last
successful run was 2026-12-02 21:09 UTC. The first failure was 2026-12-03 12:55 UTC.

Refuted: the SHA-pinned checkout was never the cause. The pinned commit `11d5960a326750d5838078e36cf38b85af677262` is the same commit
`@v4` resolved to on the successful run.

Administrative step required: the repository's Actions policy must allow `pull_request_target` for the two CLA workflows (documented
in the Actions policy guide, scoped to those workflow files).

## Decision: the custom fetch is reverted

The first-party `git clone` fetch was removed. It added about 80 lines of security-sensitive shell that solved no confirmed problem,
and the SHA-pinned checkout with `persist-credentials: false` is the simpler secure option. The adversarial tests for the fetch
were removed with it. The checkout properties they guarded are kept, in the guard and in `tests/test_cla_checkout_security.py`.

## Security properties now enforced

`scripts/check_cla_workflow_security.py` keeps every original assertion and adds, for every checkout step in the CLA workflows:
- the action is pinned to a full commit SHA (no tag, no branch);
- the ref is the literal `staging` or `main`, never an expression;
- `persist-credentials: false` is set;
- no `repository:`, `token:`, `submodules:` or `fetch-ref:` key is set;
- no workflow references the PR head or a PAT;
- the trusted audit holds no `statuses: write` and defaults to `contents: read`.

`tests/test_cla_checkout_security.py` applies 15 adversarial mutations to a copy of the real workflows (repository substitution, a ref from
the event, a PR merge ref, a tag instead of a SHA, persisted credentials, a custom token, submodules, PR-head interpolation, a PAT, a write
scope on the trusted audit, an unprotected signing group, cancellable signature writes, and a reintroduced CLA Assistant). The guard
rejects every one, and it passes on the real workflows.

## App-bound publication (prepared, default unchanged)

The engine can publish the result as a check run named `CLA v2 / agreement`, created with a GitHub App installation token
(`CLA_PUBLISH=check` or `both`, `CLA_CHECK_TOKEN`). The default remains the commit status, so nothing changes until the owner creates the
App. Without the token the engine stops; an `error` result is published as failure. `tests/test_cla_app_check.py` covers 8 cases.
The administrative steps are in `docs/ci/cla-app-configuration.md`.

## Verification

- Hosted, enforcement job (dispatch run 47378603416, head `405f733`): the protected fetch step and the engine step succeeded, and
  `CLA v2 / agreement` = success. That run used the earlier fetch implementation.
- Local: guard passes; 71 CLA tests pass (engine, evidence, shadow, presentation, checkout security, App publication).
- Automatic `pull_request_target` execution is not verified: it fails at startup until the repository policy above is set.

## Evaluation gate

- The engine's agreement tests pass: a verified contributor is approved, an unsigned contributor is blocked, tampered evidence is
  rejected, and an API failure posts an error status.
- The App-bound publication tests pass: the default channel is the status; the check channel posts a check run named like the
  required context; `error` maps to failure; a missing App token stops the job; the token never appears in the payload.

## Human approval gate

Pending. No approval is claimed. The owner decides:
1. The repository Actions policy that allows `pull_request_target` for the two CLA workflows (administrator action).
2. Whether to create the App and enable `CLA_PUBLISH=both`, per `docs/ci/cla-app-configuration.md`.
3. Whether the ruleset binds `CLA v2 / agreement` to the App (not applied here).
