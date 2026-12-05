# Proposed administrative changes (for explicit owner approval)

Nothing in this document has been applied. Each change needs an owner decision, and most need an administrator. The repository
history shows what each change would affect.

## 1. Ruleset `Protect staging` (id 18716264): review requirements

Current: `required_approving_review_count: 0`, `require_code_owner_review: false`, `dismiss_stale_reviews_on_push: false`.

Consequence: a pull request can change a mandatory gate (`.github/workflows/**`, `scripts/**`) and merge without any review.
CODEOWNERS already names `@MonikaDvorackova` for those paths, so the owner is aware of them; the ruleset does not enforce it.

Proposed:
- `required_approving_review_count: 1` (owner review).
- `require_code_owner_review: true`.
- `dismiss_stale_reviews_on_push: true`.
- `require_last_push_approval: true`.

Effect on this branch: none of the existing CI checks change. It adds one human review per merge. Needs the owner's decision on the merge
workflow (the owner is the only maintainer listed).

## 2. Ruleset `Protect main` (id 18716261) and `Protect staging`: `CLA v2 / agreement` binding

Current: the required context `CLA v2 / agreement` has `integration_id: any` in both rulesets. The engine publishes it as a **commit
status** (`POST /repos/{repo}/statuses/{sha}`). A commit status has no GitHub App identity. Any actor with `statuses: write` on the
repository can satisfy the requirement, including a workflow that a pull request adds to its own branch.

Proposed: the engine publishes a **check run** through the Checks API, from a GitHub App dedicated to CLA verification (section 3).
The ruleset then binds the required check to that App's integration id. A pull request workflow cannot post a check run as that App,
because the App's private key is not available to it.

Migration, in order (no gap in enforcement):
1. Create the App (section 3) and install it on the repository with the minimum permissions.
2. Engine publishes both the existing commit status and the new check run for a period. The required context name stays the same.
3. Verify on a test pull request that the check run is accepted and the status matches.
4. Owner changes the rulesets to bind the context to the App's integration id.
5. Remove the commit-status publication.

Rollback: the ruleset change reverts to `integration_id: any`. The commit status continues until step 5.

## 3. GitHub App for CLA verification: requirements

- Name: a dedicated App, for example `aigov-cla-verifier` (owner to choose).
- Owner: the organisation (`AIGovDev`), not a person.
- Repository access: `aigov-core` only.
- Permissions (minimum):
  - Checks: read and write (publish the CLA check run).
  - Pull requests: read (read the PR and its commits).
  - Issues: read (comment events, for re-checks).
  - Contents: read on the protected `staging` branch and write only on the `cla-signatures` branch. If GitHub cannot scope write to one
    branch for an App, keep `contents: write` and protect `cla-signatures` with a ruleset that allows only the App.
  - Statuses: write (only for the transition period in section 2).
- Events to subscribe: `pull_request`, `issue_comment`.
- Private key: generated once by the owner, stored as an encrypted secret in a **protected environment** (for example `cla-verifier`)
  with required reviewers. The workflow declares `environment: cla-verifier` on the job that uses it. A pull request cannot use the
  environment without the reviewer's approval.
- Token: the workflow exchanges the App key for an installation token (`actions/create-github-app-token`, pinned by SHA). The token is
  short-lived and is never printed.
- Trusted execution: the App's job checks out `staging` only, never the pull request head (as today).
- Cost: no paid infrastructure. The App is free; GitHub Actions minutes are unchanged.

What is **not** requested here: creating the App, generating or storing the key, or installing the App. Those are owner actions.

## 4. Required workflows (repository or organisation ruleset feature)

Purpose: make the mandatory gate workflows run from a file on the base branch, so a pull request cannot change them for its own check
(finding S-02).

Requires: the ruleset "required workflows" feature (available on the organisation plan; confirm with the owner before enabling). Scope:
`staging` and `main`. Workflows: `aigov-ci.yml` (`aigov-core-portable`), `compliance.yml`, `security-scan.yml`, `supply-chain-audit.yml`,
`agent-reference.yml`, `python-aigov.yml`, `enforce-branch-policy.yml`, `oss-developer-experience.yml`. The CLA engine is covered by
section 2.

Caveat to verify before enabling: a required workflow runs the base-branch version of the file, so a fix in a pull request to a
gate takes effect only after it is merged. Changes to the gates therefore need a separate process (section 1).

## 5. Multi-host PostgreSQL as a required merge gate (audit item 21)

Proposed required context: `Separate Core processes, failure recovery, and failover` (`multi-host-postgres-ci.yml`).

Evidence for the change: it is the only PR-level run of the distributed-authorization tests (real Core processes, PostgreSQL
failover, durability, rollback, migration). It currently runs on every PR touching its paths and is informational.

Cost: about 16 minutes wall-clock (median, 47 runs). The critical path of a PR becomes at least this long. Mitigation in this branch:
the shared release build (item 16) applies to `agent-reference` only; the same pattern would apply to `multi-host-postgres-ci.yml` in a
follow-up.

Decision needed: whether to make it required, and whether to add a path filter so it is required only on PRs that touch its paths (a
required check that does not run on other PRs must then be exempted, which is item 6's concern; the job should run on every PR instead).

## 6. Forgery reproduction (audit item 3): isolated environment

Goal: show, in an isolated repository, that a pull request workflow can satisfy the CLA requirement, and that the App-bound check
(section 2) prevents it.

Needed: an isolated repository (or a fork in a separate account) with copies of the two rulesets, the CLA workflow, and a test pull
request. Creating a repository is an administrative action and is not done here. The owner decides whether to create it and whether
to delete it afterwards.

Expected result if the analysis is right: the test pull request posts a commit status `CLA v2 / agreement = success` from its own
workflow, and the ruleset accepts it. After the App-bound check exists, the same test is refused.

## 7. CLA automatic execution (audit item 1, root cause not confirmed)

Facts:
- Every `pull_request_target` CLA run has failed at startup since PR #553 merged (2026-12-03 12:55 UTC). The last success was 2026-12-02.
- The workflow file is valid (`actionlint`). The same file runs under `workflow_dispatch` and `pull_request` workflows. The pinned SHA
  `11d5960a…` is the official `actions/checkout` commit, and it is the commit `@v4` resolved to on 2026-12-02.
- The exact GitHub validation message is not available through the API. It is visible on the run page (`workflow file issue`).
- A first-party `git clone` replacement (PR #564, draft) fails the repository's security guard, which requires `actions/checkout`.

Options, in order of preference:
1. The owner reads the annotation on https://github.com/AIGovDev/aigov-core/actions/runs/47128049485 and sends the text. This is the
   only evidence that would confirm the cause.
2. A `workflow_run` pattern: a `pull_request` workflow with no secrets records the PR number; a `workflow_run` workflow on the base
   branch reads only that number from the event and publishes the status. It never checks out the pull request head. This avoids
   `pull_request_target` entirely. It requires a change to the trigger model, and the guard test must be updated deliberately. Because
   `workflow_run` runs the default-branch version of its file, it must be merged to `main` before it takes effect.
3. The first-party checkout (PR #564), if the owner approves changing the security guard to accept it.

Until one of these is in place, `CLA v2 / agreement` on a pull request is published by a manual `workflow_dispatch` of the engine on
that PR's branch. That is the same engine and the same signature checks; it is not automatic.
