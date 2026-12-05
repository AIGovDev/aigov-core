# Integration sequence into staging (2026-12-04)

Status: **prepared; no protected merge performed.** Each merge into `staging` needs the owner's approval. This document records the order, the dependency reasons, the expected heads and the checks that must hold at each step.

## Branches and their verified state

| Branch | Role | Head | Relationship |
|---|---|---|---|
| `release/0.4.0-rc.1` (PR #567) | Consolidated integration: #563, #564, #565 and the 0.4.0-rc.1 preparation; restored SHA-pinned CLA checkout | `880deee` (code head; a docs-only commit may follow) | Contains #563, #564 (retired custom fetch replaced by the pinned checkout), #565 |
| `feat/production-readiness-hardening` (PR #537) | Production readiness hardening | `d5db500` | Contains the integration above (merged, not rebased), so its staging diff is #537-only work plus the integration |
| `chore/post-merge-553-validation` (PR #563) | Post-merge #553 validation | `55ab575` | Subset of #567 |
| `fix/cla-pt-checkout` (PR #564) | CLA first-party fetch (superseded by the restored checkout) | `089dd4f` | Subset of #567; its custom fetch is not in the restored form |
| `ci/remediation-phase1` (PR #565) | CI remediation | `c70743c` | Subset of #567; `aigov-ci.yml` also changed by #537 (merged cleanly, every added line present in the integration) |

## Order

1. **PR #567 into `staging`** (first). It is the validated consolidated head. It carries the restored CLA checkout, the guard and its tests, the release preparation and the reports required by the compliance gate.
2. **PR #537 into `staging`** (second). After step 1, `staging` contains the integration; #537 already contains it, so the second merge adds only #537-only changes. The shared files (`docs/release/production-readiness-checklist.md`, `.github/workflows/aigov-ci.yml`) are reconciled in #537's head.
3. **Close superseded PRs #563, #564, #565** after step 1 (owner action; their content is in #567).

Do not merge #537 before #567: #537's staging diff then includes the integration commits as a second copy of the same work.

## Checks required at each step (on the exact head being merged)

- Pull request mode of `compliance` must pass (its report gate compares against the merge base with `staging`, not against `HEAD^`).
- `CLA v2 / agreement` status must be `success` on that head (the engine runs automatically on pull requests into `staging`; it was verified on #567 and #563).
- Release validation and the Python suites must pass on that head.

## Expected heads (for the merge operator)

Record the merge commit that lands on `staging` after each step. The heads above are the heads verified in this document's CI, in this order.

## Not part of the sequence

No tag (`0.4.0-rc.1` is not tagged), no publication, no deployment, no change to protected rulesets, and no closure of issue #501.
