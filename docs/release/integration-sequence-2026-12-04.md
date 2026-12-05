# Integration sequence into staging (reconciled 2026-12-05)

Status: **prepared; no protected merge performed.** Every merge into `staging` and every PR close needs the owner's explicit approval.

## Current state (verified on GitHub)

- `staging` is at the merge of PR #563 (merged 2026-12-05 14:00Z). PR #563 is complete; its report is on `staging` and is kept.
- Single final integration vehicle: **PR #537** (`feat/production-readiness-hardening`). It contains everything that the other open branches contain, verified by ancestry:
  - staging after #563 (merged in);
  - PR #565 at 08f694a (remaining remediation items, junit skip gate, caching) (merged in);
  - PR #564 at e68221d (CLA App-bound publication and pinned checkout) (merged in; conflicts resolved in its favour);
  - the release candidate 0.4.0-rc.1 preparation and the single consolidated report (`docs/reports/integration-2026-12-04.md`).
- Its change set against `staging` is: one new report file, no deletions, and the CLA, release and CI changes listed above.

## Superseded branches (close only after the merge, owner action)

| PR | Head | Why it is superseded |
|---|---|---|
| #567 (`release/0.4.0-rc.1`) | 918085e | Its content is contained in #537 (merged in), but it lacks the newer #564 and #565 commits. Do not merge. |
| #564 (`fix/cla-pt-checkout`, draft) | e68221d | Contained in #537. Close after #537 merges. |
| #565 (`ci/remediation-phase1`) | 08f694a | Contained in #537. Close after #537 merges. |
| #563 | merged | Already on staging. |

## Merge sequence

1. **Check #537's final head** (the head recorded in its PR body): every required check green, `CLA v2 / agreement` = success on that head, `compliance` pull_request run passing (one report file in the change set).
2. **Owner approves and merges PR #537 into `staging`** (a protected merge). Use a merge commit, not a squash, so that the integrated history stays visible.
3. **Close #564, #565 and #567** with a comment that points to the merge commit on `staging`.
4. **Post-merge check on `staging`:** release validation (Python, Rust), the CLA engine status on a test pull request, and the artefact rebuild against the staging merge commit (see the release artefact procedure).

Do not merge #537 before the checks in step 1 pass; do not merge #567, #564 or #565 separately.

## Merge commands (for the owner, after approval)

```text
# 1. Confirm the expected head of PR #537 (the head in its PR body), then:
gh pr view 537 --repo AIGovDev/aigov-core --json headRefOid,mergeable,mergeStateStatus
# 2. Merge (owner action; a merge commit):
gh pr merge 537 --repo AIGovDev/aigov-core --merge --match-head-commit <expected-head-sha>
# 3. Close the superseded PRs after the merge:
gh pr close 567 --repo AIGovDev/aigov-core --comment "Superseded by #537 (merged)."
gh pr close 564 --repo AIGovDev/aigov-core --comment "Superseded by #537 (merged)."
gh pr close 565 --repo AIGovDev/aigov-core --comment "Superseded by #537 (merged)."
```

## Not part of the sequence

No tag (`0.4.0-rc.1` is not tagged), no publication, no deployment, no change to protected rulesets, and no closure of issue #501.
