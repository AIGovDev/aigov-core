# CLA gate: commit enumeration above the REST cap (2026-12-12)

## Scope

`scripts/cla_audit.py` and `scripts/cla_enforcement.py` (the CLA gate) refused every PR with more than 250 commits, because
the REST pull-commits endpoint and the GraphQL `PullRequest.commits` connection are both capped at 250. A staging-to-main
promotion (PR #579, 957 commits) therefore could not be verified and stayed blocked.

Change: for PRs above 250 commits, the gate lists `base..head` from the local history after fetching `refs/pull/N/head`
(the fetched head must equal the reported head SHA) and the reported base, requires the count to equal the PR's reported commit
count, and resolves each commit's author with batched GraphQL lookups by SHA. The identity, trailer and allowlist rules are
unchanged. PRs at or below 250 commits keep the REST path. No PR code is checked out or executed.

## Evaluation gate

- `python3 -m unittest discover -s tests -p 'test_cla_*.py'`: 79 tests, OK. The new tests use a real git history of 260
  commits with a bare origin holding `refs/pull/7/head`, plus mocked GraphQL responses for batching and fail-closed cases.
- Read-only run of `audit('AIGovDev/aigov-core', 579)` against the live API: `approved: True`, authors `MonikaDvorackova` and
  `dependabot[bot]`, no unsigned authors. All 957 commits were enumerated and each resolved to a GitHub user.
- Not verified here: the workflow run itself (fetch from a shallow checkout inside `cla-enforcement.yml`); this is checked by
  the CI run of the pull request.
- Failure cases covered by tests: count mismatch, a head ref that differs from the reported head, malformed or missing SHAs, a
  commit that cannot be resolved, an unmapped author in a later batch, and counts above the safety bound.

## Human approval gate

- Not approved. The change alters a security control (the CLA gate) and needs review by the code owners before it is merged to
  `staging`.
- After a merge to `staging`, the gate for PR #579 runs this code, because the enforcement workflow checks out `staging`.
- No merge, deployment or change to branch protection is part of this report.
