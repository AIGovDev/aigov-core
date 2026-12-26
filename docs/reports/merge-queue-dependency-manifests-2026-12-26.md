# Merge queue dependency manifest classification

## Scope

Dependabot PRs #710–#714 change rust/Cargo.lock or python/pyproject.toml. The PR event recognizes the bot, but merge_group has no pull_request identity. Consequently the group diff was classified as core changes and report_gate failed, cascading into downstream required checks.

## Change

For merge_group only, evaluate the complete base-to-head diff. Manifest-only groups use the same report exemption as dependency PRs. Individual PR checks remain responsible for admission and identity. Mixed changes and workflow files remain subject to the normal report gate. Artifact validation remains enabled when reports change.

## Validation

Ran python3 scripts/ci/test_compliance_change_flags.py against the modified workflow in a temporary Git repository. Eight scenarios passed, including manifest-only merge groups, mixed code changes, workflow changes, and failed diffs. Full GitHub CI and queue execution remain to be verified.

## Evaluation gate

Eight local scenarios passed. GitHub CI and a merge-group run are required to confirm the fix in the queue.

## Human approval gate

Merge through the existing protected queue after required checks pass. No branch protection or CLA checks are bypassed.
