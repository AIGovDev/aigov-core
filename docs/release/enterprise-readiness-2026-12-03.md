# Enterprise readiness: evaluation, blockers and integration plan (2026-12-03)

Status: **NO-GO for enterprise production release.** PR #553 was merged on 2026-12-03 at 12:55Z (merge commit `c43c1cb` on `staging`, head `9318231`). Work after the merge lives on the former branch `feat/multi-host-core-integration` (commits `1174e68` to `5bb1367`, release-validation CI only) and on the local branch `local/post-merge-enterprise-validation` (not pushed). No further remote changes were made after the merge, pending the integration decision below.

Checklist counts (81 rows): 66 locally verified (including CI-verified), 1 complete within the PR #553 scope (L01), 6 blocked (G15, T09, T12, T13, T14, L09), 1 incomplete (L06), 7 not started (L02, L03, L04, L05, L07, L08, L10).

## 1. What was executed in this pass

| Item | Action | Result |
|---|---|---|
| Disk | Removed regenerable build output and temporary reproduction data in the session scratchpad: `pr553/rust/target` (5.3 GB), `pr553/target-fault` (0.8 GB), `scratchpad/repro` (0.8 GB, etcd probe data), `scratchpad/repro-art` (0.1 GB). Stopped three orphaned etcd members of an earlier run (own process tree, parent PID 1) and removed their data directory (2.0 GB) | Free space 1.1 GB to 9.4 GB. Preserved: source, uncommitted documents, failure logs, raw CI evidence, databases, volumes, `scratchpad/kc`, `pgdata`, `graphs`, `repro553` |
| Docker | Read-only inspection only. No restart, no prune, no volume change | Unchanged (see T09 row) |
| T12 | `release-validation` on `5bb1367`: Rust suite passes; full Python suite 1717 passed, 79 skipped, 1 failed | See section 3 |
| etcd isolation | Diagnosed; see section 3 | Cause not determined; diagnostics added (local only) |
| Railway (read-only) | Deployment list for `aigov-staging/staging/audit` | Unchanged: no newer deployment than 2026-11-24 |
| Reproducibility (L09) | Downloaded the two runners' artifacts of run 46967165109; compared 18 file digests | Identical on both runners |
| Offline release verifier (L09) | `verify_release_provenance.py` run on those artifacts | Fails as expected for a non-release build: no SBOM; the binary does not embed the revision (the release build sets `AIGOV_BUILD_REVISION`) |

## 2. Verification evidence (verified on the stated commits)

- Code head `c89f777` (CI): 39 runs, 38 success; `CLA Assistant` skipped by design.
- Stress: 18 consecutive runs on `c89f777`, each `24 passed, 0 failed` (T02 closed on its own rule).
- Full Rust suite on `5bb1367` (fresh Ubuntu 24.04 VM): passes.
- Full Python suite on `5bb1367` (fresh Ubuntu 24.04 VM): 1717 passed, 79 skipped, 1 failed (the isolation readiness test).
- Multi-host PostgreSQL, formal invariants, reproducibility (two runners), python-aigov, aigov-ci, container-runtime, agent-reference: success on `c89f777`/`cbd55b6`.

## 3. Failed checks and their causes

### 3a. The isolation test (`test_fencing_isolation_dpv.py`): root cause found

- Failure on CI (runs 47130078119, 47130078119's successors, 47138436110): line 68, the readiness check, after 40 s.
- Evidence from run 47138436110: the readiness report printed the probe's own output. Each cluster had three members, all peer and client ports owned by etcd, a leader elected at term 2 within 1 s of start, and `endpoint status` showing `IS LEADER` and equal raft indexes. The probe `etcdctl endpoint health` exited 0 and printed three `is healthy` lines, **on stderr** (etcdctl 3.4.30, CI).
- Root cause: the test counted `is healthy` on stdout only. etcdctl 3.4 writes the per-endpoint verdicts to stderr; 3.5 and later write them to stdout. Locally (etcdctl 3.7.4) the lines are on stdout, which is why the test passed on the development host and failed only on the runners.
- Fix (test probe only): the probe reads both streams and requires exit code 0 and three healthy endpoints. The 40 s bound, the wait loop and the assertion are unchanged. No retry was added. Verified locally: the isolation file passes (2 of 2).
- Diagnostic iterations used: 3 (the failing run and its report, the local stream check, the corrected probe).

### 3b. The "newly failed" checks on the merged revision

- `release-validation` failure on `9318231` (run 47109596063): this was my first manual dispatch of the workflow on the merged head, before its CI environment was fixed. It failed on a missing migration (`aigov_issued_api_keys` does not exist). Cause: the job's PostgreSQL service starts empty and no step applied the migrations. This is an **incomplete CI environment**, not a product regression. Fixed on the former branch in `1174e68` to `5bb1367` (migrations, test dependencies, PostgreSQL 16 on `ubuntu-24.04`, etcd, fault-injection builds, policy directory, `uv`).
- `CLA Assistant` `startup_failure` at 12:55:32Z (run 47110421637), at the moment of the merge: the run refers to `.github/workflows/cla.yml`, which does not exist in the repository at that commit. It is driven by the external CLA Assistant app's configuration, not by repository code. **Not a code regression**; it should be checked in the CLA app's settings by the owner.
- Assessment: neither failure exposes a product regression. Both expose gaps in the CI environment of the release-validation job and in the external CLA configuration.

## 4. Blockers: exact missing resource, permission, cost and owner action

| Requirement | Exact missing resource | Permission needed | Estimated cost | Owner action |
|---|---|---|---|---|
| T09 Docker recovery | Verified backup of `Docker.raw` (9.7 GB used) and of two PostgreSQL data volumes; about 20 GB free on the host or an external disk | Approval of a maintenance procedure with a Docker Desktop restart | $0; 1 to 2 hours | Approve steps 1 to 6 of `docs/operations/docker-io-recovery-2026-12-03.md` |
| T12 independent Linux VM | A registered, independently provisioned Linux VM (the self-hosted runner `aigov-nightly` is not registered) and the isolation failure resolved with evidence | Provision the VM; permission to register it as a runner | One small VM; cost depends on provider (owner decision) | Choose provider and budget; provide the VM; approve pushing the diagnostic change |
| T13 separate hosts | Two Core hosts and one managed PostgreSQL reachable from both, with the `AIGOV_TEST_EXTERNAL_*` variables | Provision infrastructure; network access between hosts | Three small hosts plus managed PostgreSQL; a few tens of USD per month (estimate, not quoted) | Approve and provision; provide the variables |
| T14 staging provenance | The source revision of the deployment `02ebb75b-…` (2026-11-24), or a redeployment from a recorded commit | Access to the project's source history; a deployment (not done here) | $0 for the statement; a deployment has the cost of the service | State the revision or authorize a redeployment |
| G15 independent audit | An external auditor and a signed statement of work | Commissioning the audit | Not quoted; depends on scope | Decide to commission; choose the auditor; approve the scope in `docs/audit/independent-audit-package.md` |
| L09 production signing | A production signing key with defined custody, and approval of who signs | Owner decision; key creation (not done here) | Key management service cost, if used (not quoted) | Decide on key custody; approve the key; merge `release-provenance.yml` to the default branch so it can run |
| L06 enterprise acceptance | All of the above | Owner decision after the blockers are resolved | — | Decide after the blockers are closed |

## 5. GO / NO-GO

- **Enterprise production release: NO-GO.** Blockers: G15 (no independent audit), T13 (no separate hosts), T14 (staging provenance unverified), L09 (no production signing), T12 (no independently provisioned Linux VM), T09 (Docker fault, affects local reproduction only).
- **Merge of further work to `staging`: owner decision.** The merge of #553 was not authorized by this pass; the post-merge changes are CI-only.
- **Continuing internal work:** GO. The internal work that remains (diagnostic change, integration) is listed in section 6.

## 6. Integration plan (dependency order)

Current state: `staging` (`c43c1cb`) contains #553 at `9318231`. The former branch has six release-validation commits after the merge. The local branch `local/post-merge-enterprise-validation` (from `origin/staging`) contains those six commits (cherry-picked with `-x`), the isolation diagnostic, and the documents above.

Overlap with PR #537 (not modified): 55 files differ between `staging` and `feat/production-readiness-hardening`, and 286 files differ between `c43c1cb^1` and `9318231`. **Twelve files are changed by both:** `Dockerfile`, `deployments/helm/aigov-core/templates/deployment.yaml`, `docs/architecture/multi-host-core.md`, `research/lesswrong-control/control_benchmark.py`, `rust/src/aigov_api.rs`, `rust/src/audit_export.rs`, `rust/src/bundle.rs`, `rust/src/db.rs`, `rust/src/pg_ledger.rs`, `rust/tests/common/mod.rs`, `rust/tests/pg_ledger_pg.rs`, `scripts/helm/write_ci_values.py`. These need a manual three-way review before either PR lands; the post-merge changes themselves do not overlap with #537 (the release-validation workflow is not in #537's diff).

Steps, in order:

1. **L02 (done by merge, not repeated):** #553 is merged; do not merge again.
2. **Owner decision:** approve pushing `local/post-merge-enterprise-validation` as a **new** branch and a **new** PR against `staging` (not onto #553's former branch). This keeps the merged history clean.
3. **CI for the new PR:** run the relevant workflows on its exact head, plus `release-validation` by dispatch (its trigger is `main` and tags, so a `staging` PR does not run it).
4. **L03 (update PR #537):** out of this pass. Requires the three-way review of the 12 overlapping files first; #537 must be rebased or merged by its owner after that review.
5. **L04 (integrated validation of both PRs):** after L03; full Rust and Python suites on the integrated head, on a fresh Linux VM (T12 criteria).
6. **L05 (merge PR #537):** owner decision after L04.
7. **L07 (close issue #501):** owner decision; issue stays open.
8. **L08 (release candidate 0.4.0-rc.1):** after L01 to L06 and the blockers above.
9. **L09 (signed release artifacts):** owner key decision, then run `release-provenance.yml` on the default branch and verify with the offline and online checks.
10. **L10 (production deployment):** not authorized; NO-GO until the above.

Nothing in this plan pushes, merges, deploys or publishes without a separate owner approval.

## 7. What this document does not claim

It does not claim T12, T13, T14, G15, L09 or L06 complete. The GitHub-hosted runs are evidence of the code on a fresh Linux image, not an independent VM. The reproducibility result is evidence that the build is repeatable across two runners of one provider, not an independent verification of a release.
