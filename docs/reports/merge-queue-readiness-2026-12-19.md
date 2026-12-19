# Merge-queue readiness for staging (2026-12-19)

## Scope

Prepares the required checks of `staging` for GitHub Merge Queue. The queue itself is not enabled by this change; enabling it is a separate, approved setting change.

- Every workflow that produces a required staging check also runs on `merge_group` (`checks_requested`): aigov-ci, python-aigov, oss-developer-experience, enforce-branch-policy, compliance, agent-reference, security, and the CLA enforcement engine.
- Branch policy: a queue group must target `staging`; any other base fails closed.
- Compliance: a merge-group run diffs the group's explicit base SHA and refuses a checkout that is not the group head. Dependabot exemptions remain pull-request-only, so a queued dependabot change must meet the report requirement.
- Agent-reference and security use the merge group's base and head SHAs.
- CLA enforcement: a merge-group run derives the pull request from the queue branch name (`gh-readonly-queue/staging/pr-<n>-<sha>`), runs the same contributor audit, and publishes `CLA / agreement` on the group commit. A malformed group is refused. The privileged checkout remains the SHA-pinned protected `staging` ref.

## Evaluation gate

Status: pass for the local checks listed below. Repository CI on the pull-request head is the authority for merge.

- `python/tests/test_merge_queue_readiness.py`: trigger coverage on all required-check workflows; queue-name parsing; CLA publication on the group commit; an unsigned contributor fails on the group commit; a malformed group head is refused.
- The Python smoke list (`python-aigov.yml`) passes, with the agent-reference extra installed: 162 passed.
- The CLA test files and the CLA checkout security guard pass: 43 tests; guard PASS.
- The compliance trigger test now stops its pull-request segment at `merge_group`. Its assertion (no activity-type filter on the pull-request trigger) is unchanged.
- All modified workflows parse as YAML.

Not verified here: merge-group execution itself. It needs the queue to be enabled for `staging`, which is a later step. The first queue runs must be watched for each required check.

## Human approval gate

Status: pending maintainer review and explicit approval to enable the queue.

Reviewer: pending.
