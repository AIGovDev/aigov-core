# CLA consolidation: final inventory, migration and owner actions

Status: **implemented on `ci/consolidation` (PR #568). Not merged. The rulesets, the CLA Assistant app and the external integrations are unchanged.**

## 1. Final workflow inventory (CLA)

| File | Visible name | Trigger | Privilege | Role |
|---|---|---|---|---|
| `.github/workflows/cla-enforcement.yml` | CLA — Enforcement (job: CLA enforcement engine) | `pull_request_target` (staging, main), `issue_comment` (recheck or the exact signing sentence), `workflow_dispatch` | `contents: write`, `statuses: write`, `pull-requests: read`, `issues: read`; checks out `staging` only | **The only status writer.** Publishes the required commit status `CLA / agreement`. Runs `scripts/cla_enforcement.py`. |
| `.github/workflows/cla-audit.yml` | CLA — Audit (job: CLA independent audit) | `pull_request_target` (staging), `workflow_dispatch` | `contents: read`, `pull-requests: read`; no status write | Read-only independent audit (`scripts/cla_audit.py`). Not a required status. Retained until live acceptance and rejection are verified (owner action). |
| (removed) `.github/workflows/cla-security.yml` | The guard runs as the step "CLA workflow security guard" in the required job `aigov-core-portable` (`aigov-ci.yml`) | — | — | Same script, same checks. Removed in the second consolidation pass. |

Scripts: `scripts/cla_enforcement.py` (writer), `scripts/cla_audit.py` (read-only audit, imported by the writer for its API helpers), `scripts/cla_evidence.py` (signed-consent record and tamper check), `scripts/check_cla_workflow_security.py` (guard).

Tests: `tests/test_cla_enforcement.py`, `tests/test_cla_audit.py`, `tests/test_cla_evidence.py`, `tests/test_cla_presentation.py`. They run with stdlib only, no tokens, in the required job `aigov-core-portable` (`.github/workflows/aigov-ci.yml`, step "CLA enforcement, audit and evidence unit tests"). The former workflow `cla-v2-shadow.yml` ran the same tests as a non-required job and is removed.

Data (unchanged on purpose, it is audit evidence): `signatures/version1/cla.json` and the per-signature evidence records.

Not present: `.github/workflows/cla.yml` (CLA Assistant, retired). The external CLA Assistant GitHub App integration is still installed (see §4).

## 2. Renames (no logic change)

| Before | After |
|---|---|
| `cla-v2-production.yml` | `cla-enforcement.yml` |
| `cla-v2-trusted-shadow.yml` | `cla-audit.yml` |
| `cla-security-guard.yml` | removed; folded into `aigov-core-portable` |
| `cla-v2-shadow.yml` | removed (tests moved to `aigov-core-portable`) |
| `scripts/cla_v2_production.py` | `scripts/cla_enforcement.py` |
| `scripts/cla_v2_shadow.py` | `scripts/cla_audit.py` |
| `scripts/cla_v2_evidence.py` | `scripts/cla_evidence.py` |
| `tests/test_cla_v2_*.py` | `tests/test_cla_{enforcement,audit,evidence,presentation}.py` |
| required commit status `CLA v2 / agreement` | `CLA / agreement` |
| concurrency group `cla-v2-signatures-global` | `cla-signatures-global` |

The engine's internal import alias was renamed to `trusted_audit`, because the name `audit` is the enforcement function itself. A test run caught the collision before commit.

## 3. Security guards preserved

Checked by `scripts/check_cla_workflow_security.py` and `tests/test_cla_presentation.py`:
- Only `cla-enforcement.yml` has `statuses: write`, `issue_comment`, and the `/statuses/` API call. No other CLA workflow can post a status.
- The enforcement workflow checks out `staging` only, with `persist-credentials: false`, never interpolates the PR head, denies permissions by default, and serialises writes (`cancel-in-progress: false`).
- The audit workflow never checks out PR code and has no status write.
- No CLA Assistant workflow or action reference anywhere; `cla.yml` must not exist.
- Exactly two CLA workflow files exist (CLA Enforcement and the temporary CLA Audit); the visible job names are an exact reviewed set.
- Signature behaviour is unchanged: the unsigned-contributor and verified-contributor tests, the wrong-bot and cross-paired-ID tests, the idempotency test, the concurrent-writer test and the tampered-evidence test all still run and pass (50 of 50 CLA unit tests).

New checks added in this change: no version suffix in the required context or in any CLA workflow display name; the CLA unit tests run in the required job.

## 4. Migration from `CLA v2 / agreement` to `CLA / agreement` (no enforcement gap)

Facts:
- The engine runs from the **base branch**. `pull_request_target` loads `cla-enforcement.yml` and `scripts/cla_enforcement.py` from `staging`. Therefore the rename in PR #568 does **not** change how PR #568 itself is checked; its check still reads `CLA v2 / agreement` from the staging engine. The new name first appears after merge.
- The staging and main rulesets require `CLA v2 / agreement` with `integration_id: any`.

Consequence of merging #568 before the ruleset is changed: the required context `CLA v2 / agreement` is never reported again. Every pull request into `staging` or `main` then **blocks** at that check. This is fail-closed: nothing merges without a verified status. It is not a bypass, but it does stop all merges until the owner completes step 3.

Recommended sequence (owner):
1. Approve and merge #568 into `staging`.
2. Immediately after the merge, in the same window, edit the `Protect staging` and `Protect main` rulesets: replace the required context `CLA v2 / agreement` with `CLA / agreement`. Keep `integration_id` as it is now, or bind it to the first-party app as proposed in `docs/ci/proposed-admin-changes.md` §2.
3. Comment `recheck` on each open pull request. The engine then publishes `CLA / agreement` on that pull request's head. A `CLA v2 / agreement` status already on a pull request does not satisfy the new requirement.
4. Verify on test pull requests, from test accounts: an unsigned contributor gets `CLA / agreement` = failure; a signed contributor gets success. Record the results.
5. Only after step 4: remove the CLA Assistant GitHub App integration (owner), and then the retained audit workflow can be reviewed for removal (owner decision after live acceptance).

Relation to the App-bound path in `docs/ci/cla-app-configuration.md` (from staging): `CLA_PUBLISH=both` publishes the **same name** through two channels (a commit status and a check run, both `CLA / agreement`). It does not keep an old name alive. It is the owner's documented route to an App-bound requirement, and it can be used after the rename in the same way. It does not remove the block window in step 2, because the rulesets still name the old context until they are edited.

Rejected alternative: publishing both names (`CLA v2 / agreement` and `CLA / agreement`) from the engine. It would keep a second, differently named gate alive, which is the compatibility layer this change removes. The owner may choose it if the merge-block window is unacceptable; it would then need its own removal step.

## 5. What was verified here, and what is not

Verified locally on the consolidation branch:
- 50 of 50 CLA unit tests pass (`python3 -m unittest discover -s tests -p 'test_cla_*.py'`).
- `scripts/check_cla_workflow_security.py` passes.
- actionlint exit 0 on the four changed workflows.

Not verified here, and cannot be verified on #568:
- Live signed and unsigned enforcement under the new name. `pull_request_target` runs the staging engine, so this needs the merged code and test accounts (owner action).
- That `CLA / agreement` is the status the rulesets require. This needs the ruleset edit in §4 (owner action).

## 6. Owner actions (none performed here)

1. Approve and merge #568 into `staging` (after its CI is green on the final head).
2. Edit the `Protect staging` and `Protect main` rulesets: required context `CLA v2 / agreement` → `CLA / agreement` (§4 step 2). Decide whether to bind the context to the first-party app (`docs/ci/proposed-admin-changes.md` §2). Until it is bound, any token with commit-status write access to the repository could forge the status.
3. Run the live signed and unsigned verification with test accounts (§4 step 4).
4. Remove the CLA Assistant GitHub App installation (external). Confirm first that the CLA Assistant check no longer appears.
5. Decide when to remove the audit workflow `cla-audit.yml` (after live acceptance).

## 7. Temporary default branch = staging (2026-12-06): conditions for restoring main

What was done (owner-approved): the repository default branch was changed from `main` to `staging`, after a read-only inspection showed that no service in Railway project `aigov-staging` has a GitHub source (`source.repo = null` for `audit` and `Postgres`; one environment), so the change cannot trigger a Railway deployment. The staging ruleset was migrated from `CLA v2 / agreement` to `CLA / agreement` (25 contexts, bypass actors empty, enforcement active). `cla-enforcement.yml` and `cla-audit.yml` are registered; genuine enforcement runs on PR #572 and PR #571 published `CLA / agreement = success`; audit runs succeeded.

Conditions that must all hold before `main` is restored as the default branch:
1. `main` contains `cla-enforcement.yml` and `cla-audit.yml` with the same content as `staging` and the scripts they call, so that the registered definitions match the staging engine. Otherwise the registry falls back to the broken `CLA v2` definitions on `main`.
2. The `Protect main` ruleset requires `CLA / agreement` (not `CLA v2 / agreement`) and the owner has verified that a `main` pull request gets that context from the enforcement workflow.
3. No scheduled, release or deployment workflow changes behaviour on the switch: `release-validation` nightly schedule, `security` weekly schedule and `huggingface-live` schedule move to the default branch; `staging-deploy` remains manual and gated by the unset `STAGING_DEPLOY_ENABLED` variable.
4. The Railway service sources are re-inspected read-only with the same method before the switch back.
5. Signed and unsigned contributor behaviour has been verified with real accounts (still open: no unsigned human account is available to this session).

Do not restore `main` as the default branch before conditions 1 and 2 hold: that would recreate the deadlock described above.
