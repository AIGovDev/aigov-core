# Protecting the aggregate gate definitions (administrative configuration, owner action)

Status: **prepared; not applied.** Changing rulesets, CODEOWNERS or branch protection is an administrative change. It is not made here.

## Why it is needed

The aggregate gates (`compliance-gate`, `integration-gate`, `supply-chain-gate-a`, `supply-chain-gate-b`) are defined in workflow files. A
pull request runs the workflow files of its own head, so a pull request can change what its gate checks (finding S-02 in
docs/ci/consolidated-findings.md). A test in this change (tests/test_aggregate_gate.py and tests/test_change_scope.py) proves the decision
logic rejects every non-success state, but it cannot stop a pull request from editing the decision.

## Options (owner chooses; both are administrative)

1. **Required workflows from the protected base branch (preferred).** In the staging ruleset, require the workflow files of the base
   branch (the gate workflows, `.github/workflows/compliance.yml`, `agent-reference.yml`, `supply-chain-audit.yml`, `security-scan.yml`)
   so that the gate runs from `staging`, not from the pull request head.
2. **CODEOWNERS.** Add `.github/workflows/** @<owner-team>` and `tests/test_aggregate_gate.py`, `tests/test_change_scope.py` as code-owner
   paths and require code-owner review on `staging`. This does not protect the gate by itself; it makes a change to it visible and blocks
   merging it without the owner.

## What is prepared in the repository

- `.github/CODEOWNERS` routes review of the gate definitions (`.github/workflows/**`, `scripts/ci/**`, the gate tests and this document)
  to the owner. By itself it does not block anything: GitHub only enforces code-owner review when the ruleset requires it.
- Enforcement needs, on the protected base branch (`staging`, and `main`), all of the following (owner action):
  1. Require a pull request before merging, with at least one approval, and **Require review from Code Owners**.
  2. Dismiss stale approvals when new commits are pushed.
  3. Require the nine status checks in docs/ci/ci-consolidation-migration.md (the aggregates, not the jobs).
  4. Bypass actors: none, or only the owner with the bypass recorded.
  5. Required workflows from the base branch for the four gate workflows (option 1 above), so that a pull request cannot change the
     workflow that decides its own gate.

## Steps (owner)

1. Settings → Rules → Rulesets → `Protect staging`: add the gate workflow files as required workflows from the base branch (option 1).
2. Keep the 9 required statuses (docs/ci/ci-consolidation-migration.md); add `compliance-gate`, `integration-gate`, `supply-chain-gate-a`,
   `supply-chain-gate-b` during phase 0 as described there.
3. Add a CODEOWNERS entry for `.github/workflows/**` if option 2 is used.
4. Verify with a throwaway pull request that edits a gate definition: the gate must still run the base definition, or the pull request must
   require code-owner review.

## Not changed by this pull request

No ruleset, CODEOWNERS entry or branch protection was changed. No merge was made.
