# CI remediation report (2026-12-03)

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
