# Consolidated outstanding CI/CD and security findings (2026-12-04)

Source: the CI/CD audit of 2026-12-03 (PR #565, `docs/ci/ci-remediation-checklist.md`), the security review of PR #564 (2026-12-04), and the trial integration of #563, #564, #565 and #537. One list; each item has one status.

Status: **Done** (implemented and checked), **Owner** (needs an owner decision or an administrative change; not applied here), **External** (needs an account or infrastructure outside this repository), **Open** (actionable, not done).

## CI/CD findings

| ID | Finding | Status | Note |
|---|---|---|---|
| C-01 | CLA v2 `startup_failure` on `pull_request_target` runs (3 workflows, no jobs) | Done (verified on the new PR #567: both CLA runs and the agreement status succeeded automatically); the earlier startup failures were not reproduced on new pull requests | Reproduces on PR heads with files identical to staging; cause not determined from the API. Needs the owner to read the Actions UI and check the org Actions policy |
| C-02 | Required checks that stay Expected because of path filters | Done | `python-smoke` has no path filter (#565 item 6) |
| C-03 | Empty-report false green in compliance | Done | #565 item 11 |
| C-04 | `|| true` masking failures | Done | #565 item 12, with stated exceptions |
| C-05 | Script injection through expressions | Done | #565 S-14 |
| C-06 | Obsolete branch triggers | Partial | #565 item 13; `main` and `staging` reconciliation remains |
| C-07 | Negative controls for mandatory gates | Partial | Change-flag gate and Helm guards done; PostgreSQL skip gate open |
| C-08 | Stress failure attribution (test id not reported) | Open | `python/tests` harness change needed |
| C-09 | Redundant workflows and builds | Done | #565 items 15, 16, 20 |
| C-10 | Secure caching | Partial | `Swatinem/rust-cache` SHA-pinned in the portable job; pip cache open |
| C-11 | Extended stress moved to schedule | Partial | Daily schedule added; PR coverage kept |
| C-12 | Multi-host PostgreSQL as mandatory gate | Owner | Proposal only (#565 item 21) |
| C-13 | Action pinning drift on `main` (`@v4` in two CLA files) | Owner | Reconciliation on `main` needs the owner |
| C-14 | Self-hosted runner `aigov-nightly` on a scheduled job | Owner | Isolation must be documented by the owner; no runner is registered |

## Security findings

| ID | Finding | Status | Note |
|---|---|---|---|
| S-01 | Required-check forgery: commit statuses carry no app identity | Owner | Needs a GitHub App bound check (`integration_id`) and a ruleset change |
| S-02 | Required gates can run PR-branch code | Owner | Ruleset "required workflows" pinned to the base branch, or a base-only gate |
| S-03 | `pull_request_target` boundaries | Done (verified) | Privileged CLA jobs check out `staging` only |
| S-04 | CLA engine `contents: write` covers unprotected branches | Owner | Protect `cla-signatures` in repository settings |
| S-05 | Secret exposure | Done (verified) | `AIGOV_STAGING_API_KEY` confined to the dispatch-only job |
| S-06 | Self-hosted runner on a scheduled job | Owner | See C-14 |
| S-07 | Action pinning on `main` | Owner | See C-13 |
| S-08 | Least privilege | Done (verified) | |
| S-09 | Cache poisoning | Done | Cache only in PR-path build jobs |
| S-10 | Artifact integrity | Done | Shared Core artifact digest-verified in each consumer |
| S-11 | Environment reviewers for staging | External | Needs admin scope to inspect |
| S-12 | Branch protection and bypass | Owner | Ruleset review; bypass actors not inspected |
| S-13 | Production and staging isolation | Done (verified) | No production deployment in CI |
| S-14 | Script injection | Done | #565 |
| S-15 | #564: token passed to `printf` on a command line | Retired | The custom fetch is replaced by the SHA-pinned checkout (approved restoration); no token is passed to the checkout |
| S-16 | The privileged CLA job runs `scripts/cla_v2_production.py` from the protected checkout of `staging` and reads the event payload | Done (reviewed) | The PR head is never fetched or executed; the checkout is pinned to `staging` with credentials not persisted |

## Items that must not be removed (from the #565 controls list)

Every required staging context; the CLA enforcement engine, its required status, the signature branch and the trusted-checkout rule; SHA pinning; the two-runner reproducibility comparison; the multi-host PostgreSQL evidence.
