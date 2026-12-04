# CLA v2 first-party protected fetch, and the confirmed startup root cause (2026-12-04)

Scope: PR #564 (`fix/cla-pt-checkout`). Changes the two privileged CLA workflows, the CLA security guard, and the CLA tests.

## Confirmed startup root cause

The exact validation message was obtained from the public run page of `CLA v2 production` (run 47128049485, `pull_request_target`,
`startup_failure`):

> GitHub restricts `pull_request_target` on public repositories by default. To allow the event trigger, configure an Actions policy.

GitHub's documentation describes a default event policy that blocks `pull_request_target` in public repositories. It runs in evaluate
mode and was scheduled for enforcement on 2026-12-02. The repository is public. The last successful `pull_request_target` CLA run was
2026-12-02 21:09 UTC; the first failure was 2026-12-03 12:55 UTC. The earlier hypothesis (the SHA-pinned checkout) is refuted: the pinned
commit is the same commit `@v4` resolved to on the successful run.

So automatic `pull_request_target` execution is blocked by a repository setting that only an administrator can change. No workflow
change can fix that setting. The protected first-party fetch below reduces the privileged surface either way.

## Security comparison: before and after

| Property | Before (actions/checkout, PR #564 first version) | After (first-party fetch) |
|---|---|---|
| Repository identity | implied by `${GITHUB_REPOSITORY}` | constant `AIGovDev/aigov-core`; any other repository refused before any git call |
| Ref | `ref: staging` | `refs/heads/staging` only; no event or input reaches a command |
| Commit | branch tip at checkout time | resolved, fetched by full SHA, and HEAD verified equal to it |
| PR head | never fetched | never fetched (no `refs/pull`, no head ref or SHA in any command) |
| Token in process arguments | the earlier clone passed a basic-auth header in argv | the header is passed only through `GIT_CONFIG_KEY_0`/`GIT_CONFIG_VALUE_0` in the environment of the two network commands |
| Persistent credentials | `persist-credentials: false` (action) | no git configuration written; no credential helper; no remote added; `.git` removed after verification |
| Submodules and hooks | not controlled by the clone | `--no-recurse-submodules`; `core.hooksPath=/dev/null`; empty template; a commit that declares submodules is refused |
| External git configuration | not controlled | `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `credential.helper=` cleared, `protocol.file.allow=never` |
| Failure handling | action failure stops the job | strict shell; every check exits non-zero; no `|| true`, no `continue-on-error` |
| Tracing and logs | not controlled | `set -x` forbidden (guard checks every shell-option form); the token and header are masked |
| Token permissions | job-level `contents: write`, `statuses: write` (unchanged) | unchanged for the enforcement job; the trusted audit keeps `contents: read` and no statuses |
| Third-party code in the privileged job | `actions/checkout` pinned by SHA | none for the fetch; the immutable SHA pins elsewhere are unchanged |

## What the guard now checks

`scripts/check_cla_workflow_security.py` verifies properties, not a particular action. All original assertions that still apply are kept:
triggers, `permissions: {}`, `cancel-in-progress: false`, no PAT, no PR-head interpolation, ephemeral `github.token`, and the
`cla-v2-signatures-global` concurrency group. Any `actions/checkout` step must set `persist-credentials: false`.

## Adversarial and runtime tests

`tests/test_cla_trusted_fetch_security.py` (24 tests, no network, no real credential):

- Guard mutations (13): repository substitution; branch interpolated from the event; PR ref fetch; PR head SHA as an input; token in a
  command line; credential persistence through `git config --global`; remote added; tolerated failure (`|| true`); submodules not refused;
  shell tracing via `set -euxo`; `.git` retained; engine run outside the verified tree; checkout without `persist-credentials: false`;
  missing fetch step; a trusted audit with `statuses: write`.
- Runtime (the real step script under bash, with a recording fake `git`): repository substitution refused before any git call; missing
  token refused; unresolvable branch fails closed; failed fetch fails closed; HEAD mismatch fails closed; a submodule declaration fails
  closed; the token never appears in any git argument or in the output (the `::add-mask::` runner command is excluded from the check);
  the positive path fetches from a local fixture, verifies HEAD, and leaves no git metadata.

## Verification of the agreement gate

Existing engine tests (`tests/test_cla_v2_production.py`, `tests/test_cla_v2_evidence.py`) cover: a verified contributor is approved; an
unsigned contributor is blocked; an API failure posts an `error` status; tampered stored evidence is rejected; a wrong bot identity and a
cross-paired bot identity are not exempt; a concurrent writer must produce a verified winner. All 46 pass with this change.

A `workflow_dispatch` of the enforcement engine on this branch, run in GitHub Actions, published `CLA v2 / agreement` = success on the
PR head `405f7330ae8cf2e9e520823bcd32a40c43e6372a` (run 47378603416). In that run the step "Fetch the protected staging commit
(first-party, fail-closed)" succeeded against the real repository, and the engine step succeeded after it. The earlier run 47142382392
exercised the earlier clone step on the previous head.

## Automatic execution

Automatic `pull_request_target` execution is not fixed by this change. It stays blocked until an administrator configures an Actions
event policy that allows `pull_request_target` for this repository, or the trigger model is changed (see the proposal document in PR
#565). This will be verified only after a `pull_request_target` run starts on the corrected base branch.

## Evaluation gate

- Guard: `python3 scripts/check_cla_workflow_security.py` passes on the current workflows; 13 adversarial mutations are rejected.
- Hosted: the fetch step and the engine step succeed in GitHub Actions (run 47378603416). The automatic `pull_request_target` runs still
  fail at startup because of the repository policy above; that is not a fault in the fetch.
- Tests: 72 CLA tests pass locally (engine, evidence, shadow, presentation, trusted-fetch security).
- `actionlint` on the two privileged workflows: no findings beyond shellcheck warnings that already exist on `staging`.

## Human approval gate

Pending. No approval is claimed by this report. The owner decides:
1. Whether to configure the Actions event policy that allows `pull_request_target` for this repository (an administrator action).
2. Whether to change the trigger model to `workflow_run` (a change on `main`).
3. The status of the branch protection changes in the proposal document, which are not applied here.
