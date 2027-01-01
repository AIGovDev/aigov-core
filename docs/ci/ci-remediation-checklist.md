# CI/CD remediation checklist (cumulative)

Source: the CI/CD engineering audit of 2026-12-03 (`ci-audit-2026-12-03.md`, kept with the audit evidence). Every audit finding and
every approved remediation item is listed. Status vocabulary:

- **Done (this PR)**: implemented on this branch and checked locally. Hosted CI for this PR confirms it only where stated.
- **Partial**: part of the item is done; the rest is named.
- **Needs approval**: requires an owner decision, a ruleset or administrative change, or a change to a security control. Not applied.
- **Needs external**: requires infrastructure, an account or a person outside this repository.
- **Open**: actionable, not yet done in this PR. Reason given.

## Phase 1: critical security and correctness

| # | Item | Status | Evidence / what remains |
|---|---|---|---|
| 1 | Permanently fix CLA v2 automatic execution | Needs approval | Root cause not confirmed. The pinned SHA is verified as the official `actions/checkout` commit and is the same commit `@v4` resolved to on 2026-12-02, so the pin is not a different code path. The first-party `git clone` alternative (PR #564, draft) fails the repository's CLA security guard, which requires `actions/checkout`. A decision is needed (section "CLA" in the proposal document). |
| 2 | Preserve immutable SHA pinning; no mutable tags as the permanent solution | Done (this PR) | No `uses:` was changed to a tag. The new `Swatinem/rust-cache` and `download-artifact` references are SHA-pinned (`v2.9.3` = `d1527c8f…`; the repository's existing `download-artifact` pin). |
| 3 | Investigate and reproduce the CLA status-forgery risk in an isolated environment | Needs external | The reproduction needs an isolated repository or fork with its own workflows and tokens. Creating one is an administrative action; approval is requested in the proposal document. Analysis: the CLA engine posts a commit status (`POST /statuses`), which carries no GitHub App identity, and the staging ruleset requires `CLA v2 / agreement` with `integration_id: any`. |
| 4 | App-bound CLA verification with independently protected credentials and trusted execution | Needs approval | Design and GitHub App requirements are in the proposal document. No App was created and no credential provisioned. |
| 5 | Protect mandatory merge gates from untrusted PR code | Needs approval (partial now) | Done: the mandatory gate scripts and the CODEOWNERS rules already cover `.github/` and `scripts/`. Found: the staging ruleset requires **0** approving reviews and no code-owner review, so a PR can change a gate and merge without review. Ruleset change and "required workflows" are in the proposal document. |
| 6 | Eliminate required checks that can remain Expected because of path filtering | Done (this PR) | `python-aigov.yml` (`python-smoke`, a required context) no longer has a path filter. Verified by the workflow change; the job runs on every PR. |
| 7 | Mandatory validation always produces an explicit result | Partial | Done: `postgres-integration` now fails on no collected tests, any skipped test, or any failed test (JUnit), and no longer hides a collection error with `|| echo 0`. Done: the compliance change-flag gate fails on a broken diff (see 11). Open: the stress job's "other" failure class does not name the test (see 8). Open: `compliance`'s report chain still depends on `needs` results; review when the stress job changes. |

## Phase 2: validation reliability

| # | Item | Status | Evidence / what remains |
|---|---|---|---|
| 8 | Stress-test failure attribution and complete diagnostics | Done (this PR) | Each stress invocation writes a JUnit report. The classifier names the failing test ids from that report (the pytest summary is the fallback), and when neither exists it prints the log tail instead of `unclassified`. Verified on a synthetic stress directory: a real failure is named and the job exits 1; an all-pass set exits 0. |
| 9 | Negative Helm tests for unsupported replica configurations | Done (this PR) | `scripts/helm/validate_chart.sh`: four new refusals (`replicaCount=-1`; replicas with `persistence.enabled=true`; replicas with the filesystem backend named explicitly; replicas with a non-SHA revision). Checked: the script passes (16 cases). Mutation check: removing the volume condition from the replica guard makes two refusal cases fail. |
| 10 | Resolve release-validation failures; verify the etcd port-collision hypothesis | Done (this PR; #563 holds the release-validation repair) | Verified: two clusters on one base port: the second cluster's members died with `address already in use`, and the old start still reported success (false green). `scripts/fencing/etcd_cluster.sh start` now refuses a busy port and requires a healthy quorum (two of three members) before it reports success. Verified: the second start now exits 1 with a clear message; the fencing tests pass (9 of 9). |
| 11 | Fix empty-report false-green | Done (this PR) | `compliance.yml`: `git diff` failures no longer become an empty file list, and the grep uses `|| test $? -eq 1` (only "no match" is tolerated). A negative-control test (`scripts/ci/test_compliance_change_flags.py`, four scenarios) runs in the `changes` job. Against the **original** step the control fails on "failed diff passed as no core changes" (reproduced); the fixed step passes. |
| 12 | Eliminate inappropriate failure masking through `|| true` | Done (this PR), with corrections | Removed from the compliance diff commands and the postgres skip check (see 7). Kept, with a stated reason: `aigov-smoke` diagnostics before an explicit `exit 1` (the verdict is not masked; the earlier audit overstated this); `helm-kind` diagnostics in `if: failure()`; `concurrent-isolation` cleanup `kill`; `reproducibility` diagnostics (its verdict is `exit $status`). Open: #563's `apt-get … \|\| true`. |
| 13 | Remove obsolete branch triggers; reconcile main and staging definitions | Partial | Done: push triggers now apply only to `main` and `staging` in `postgres-integration`, `concurrent-isolation-ci`, `keyless-signing-ci`, `reproducibility-ci`. Removed `develop` from `postgres-integration` (the branch does not exist). Open: main still carries the old workflow set (15 files, including `cla.yml`, the old CLA file names, `actions/checkout@v4` tags). Reconciling main needs a main-branch change (owner approval). |
| 14 | Negative controls proving each mandatory gate detects what it claims | Done (this PR) for the gates named here | Change-flag gate: four scenarios (`test_compliance_change_flags.py`). PostgreSQL skip gate: eight cases, including missing report, no tests, any skip, any failure, any error (`test_junit_skip_gate.py`). Helm replica guards: mutation-checked. Stress attribution: exit status verified on synthetic input. Not covered here: the CLA guard (covered by its own adversarial tests in #564) and the staging policy verify. |

## Phase 3: CI optimisation

| # | Item | Status | Evidence / what remains |
|---|---|---|---|
| 15 | Consolidate redundant reproducibility workflows, keep independent two-runner verification | Done on staging; PR-only work is outside this PR | On staging only `reproducibility-ci.yml` exists (two runners; kept). The PR #537 branch adds `reproducible-build.yml` (single runner, `sha256sum` of one binary; redundant, remove) and `independent-reproducible-build.yml` (two builders; merge into `reproducibility-ci.yml`). Those files belong to PR #537; they are not changed here, per the instruction to keep this work separate from #537. |
| 16 | Consolidate repeated release builds; reuse integrity-verified artifacts where equivalent | Done (this PR) | `agent-reference.yml`: one `build-release-core` job builds `aigov_audit` once, uploads it with a SHA-256 digest; `core-service`, `customer-pilot` and `sdk-wheel` download it, verify the digest, and install it at the path the tests use. Dependents run with `if: always()` and fail explicitly when the build did not succeed (a skipped required check would otherwise look like a pass). `actionlint` passes. Not used: release, attestation and reproducibility builds (they must build from source). Open: the `crash-consistency` job was not a consumer (it does not build the release Core). |
| 17 | Secure, correctly scoped dependency and compilation caching | Partly done (this PR); one owner decision open | SHA-pinned `Swatinem/rust-cache` (v2.9.3, `d1527c8f…`) is used in `aigov-ci.yml` (aigov-core-portable), `multi-host-postgres-ci.yml`, `staging-policy-verify.yml`, `nightly-full-validation.yml` and `release-validation.yml`. **Open:** `release-validation.yml` job `release-artifacts` builds release artifacts with this cache. A cache-restored build is not provenance-clean; the owner must decide whether to remove it there. This PR does not change that job. |
| 18 | Move extended stress testing to scheduled, keeping mandatory PR coverage for affected components | Done (this PR) | Full matrix (3 rounds at width W, then 3W) runs daily and on demand. On pull requests the matrix is smoke: one round at width W, with the same accounting checked against it. The PR trigger still runs for changes to the isolation components. A scheduled workflow takes effect from the default branch. |
| 19 | Move release attestation and live deployment validation to release gates | Partial | Done: `sync-huggingface-space` (publication to an external Space) is dispatch-only. Already dispatch-only: `staging-deploy`, `release-provenance`, `staging-policy-verify` live mode. Decided: `keyless-signing-ci` stays on PRs (path-filtered). Its `verify` job depends on `attest`; moving attestation alone would remove the verification. The audit's suggestion to move only `attest` was wrong and is corrected here. |
| 20 | Separate adoption metrics and unrelated operational automation from engineering validation | Done (this PR) | `weekly-adoption-metrics.yml` moved to `ops/github-workflows/` (not executed by GitHub). `ops/github-workflows/README.md` states this. `docs/community/metrics-tracking.md` updated. `huggingface-live.yml` was moved from PR to weekly schedule plus dispatch; superseded by manual-only `external-integration-demos.yml` (see [CI workflow audit](../reports/CI_WORKFLOW_AUDIT.md)). |
| 21 | Make multi-host PostgreSQL a proposed mandatory merge gate | Needs approval | Proposal only: it is the primary distributed-authorization evidence (`Separate Core processes, failure recovery, and failover`). Making it required is a ruleset change; see the proposal document. |
| 22 | Retain formal invariant validation for authorization, fencing, durability and ledger changes | Done (this PR) | `formal-invariants.yml` PR trigger is path-scoped to `formal/**`, the formal scripts, the refinement and schema checks, `rust/src/pg_ledger.rs`, `fencing.rs`, `execution_authorization.rs`, `aigov_api.rs`, `policy_*.rs`, migrations, the Python fencing/failover/fenced-target/trusted modules, and the workflow itself. The TLC check is not a refinement proof. |

## Security findings (audit section 5)

| ID | Finding | Status | Evidence / what remains |
|---|---|---|---|
| S-01 | Required-check forgery by PR-controlled workflows (commit statuses have no app identity; `integration_id: any`) | Needs approval | Analysis and fix in the proposal (check runs bound to the engine's App; required workflows). Not reproduced (item 3). |
| S-02 | Required gates run PR-branch code | Needs approval | Fix: ruleset "required workflows" pinned to a base-branch file, or a base-only gate. Proposal. |
| S-03 | `pull_request_target` boundaries | OK (verified) | The two privileged CLA workflows check out `staging` only. |
| S-04 | Engine's `contents: write` covers unprotected branches | Needs approval | Protect `cla-signatures` (repository setting). Proposal. |
| S-05 | Secret exposure | OK (verified) | `AIGOV_STAGING_API_KEY` is confined to the dispatch-only `live-staging` job. |
| S-06 | Self-hosted runner on a scheduled job | Open (document) | `nightly-full-validation` uses `aigov-nightly` (self-hosted ARM64). Needs the runner's isolation documented by the owner; no change here. |
| S-07 | Action pinning | OK; drift on main | Staging: all actions SHA-pinned. Main still uses the `@v4` tag in two CLA files (reconciliation, item 13). |
| S-08 | Least privilege | OK | 28 of 30 staging workflows declare only read permissions at workflow level; the CLA engine and shadow use `{}`; `contents: write` only in the CLA engine job. |
| S-09 | Cache poisoning | Addressed | Cache added only to PR-path build jobs. Not used in release, attestation or reproducibility jobs. |
| S-10 | Artifact integrity and provenance | Done (this PR) for the shared build | The shared Core artifact is digest-verified in each consumer (`sha256sum -c`). Keyless attestation and release provenance unchanged. |
| S-11 | Deployment authorization (environment reviewers) | Needs external | Not inspectable without admin scope. Owner to confirm required reviewers on the staging environment. |
| S-12 | Branch protection and bypass | Needs approval | Ruleset: 0 approving reviews; no code-owner review; bypass actors not inspected. See proposal. |
| S-13 | Production and staging isolation | OK (verified) | No production deployment in CI. |
| S-14 | Script injection through expressions (found by actionlint) | Done (this PR) | `compliance.yml`: `github.head_ref`, `github.base_ref`, `github.actor`, PR author login, PR head ref, `github.ref_name` and `github.repository` moved from inline `${{ }}` into `env:` variables read by the shell. |

## Enterprise mapping and measurement

- The 81-item mapping and the before and after measurements are in the audit document (section 6 and section 8). Figures from the files of this branch against `staging`:
  - workflows 30 → 29; jobs 54 → 54 (one moved workflow's job, one new shared build job);
  - workflows triggered by push 8 → 4; scheduled workflows 4 → 5; workflows with a PR trigger 22 → 21.
- Runner minutes and critical path are measured from CI on this PR, not estimated here; see the PR description for the measured run durations.
- The 45–55 minute target is an optimisation objective. It is not a justification for weaker validation, and no check was removed to reach it.

## Controls that must never be removed (audit section 9)

Unchanged by this PR: every required staging context; the CLA enforcement engine, its required status, the signature branch and the trusted-checkout rule; SHA pinning; the two-runner reproducibility comparison; the multi-host PostgreSQL tests; crash-consistency and policy-activation tests; the fault-injection exclusion check and release provenance; the formal TLC checks (now path-scoped, not removed); Helm refusal tests (extended); secret and dependency scanning; the staging live-validation gate (dispatch-only).
