# CLA v2: root cause, reverted checkout, and App-bound publication (2026-12-04)

Scope: PR #564 (`fix/cla-pt-checkout`). The two privileged CLA workflows are restored to the staging version, which uses the
immutable SHA-pinned `actions/checkout`. The guard and the engine gained the properties below.

## Confirmed startup root cause

The public run page for `CLA v2 production` (run 47128049485, `pull_request_target`, `startup_failure`) gives the validation message:

> GitHub restricts `pull_request_target` on public repositories by default. To allow the event trigger, configure an Actions policy.

GitHub's default event policy blocks `pull_request_target` in public repositories. It was scheduled for enforcement on 2026-12-02.
The repository is public, and it has no Actions policies (`GET /repos/AIGovDev/aigov-core/actions/policies` returns zero). The last
successful run was 2026-12-02 21:09 UTC. The first failure was 2026-12-03 12:55 UTC.

Refuted: the SHA-pinned checkout was never the cause. The pinned commit `11d5960a326750d5838078e36cf38b85af677262` is the same commit
`@v4` resolved to on the successful run.

Administrative step required: the repository's Actions policy must allow `pull_request_target` for the two CLA workflows (documented
in the Actions policy guide, scoped to those workflow files).

## Decision: the custom fetch is reverted

The first-party `git clone` fetch was removed. It added about 80 lines of security-sensitive shell that solved no confirmed problem,
and the SHA-pinned checkout with `persist-credentials: false` is the simpler secure option. The adversarial tests for the fetch
were removed with it. The checkout properties they guarded are kept, in the guard and in `tests/test_cla_checkout_security.py`.

## Security properties now enforced

`scripts/check_cla_workflow_security.py` keeps every original assertion and adds, for every checkout step in the CLA workflows:
- the action is pinned to a full commit SHA (no tag, no branch);
- the ref is the literal `staging` or `main`, never an expression;
- `persist-credentials: false` is set;
- no `repository:`, `token:`, `submodules:` or `fetch-ref:` key is set;
- no workflow references the PR head or a PAT;
- the trusted audit holds no `statuses: write` and defaults to `contents: read`.

`tests/test_cla_checkout_security.py` applies 15 adversarial mutations to a copy of the real workflows (repository substitution, a ref from
the event, a PR merge ref, a tag instead of a SHA, persisted credentials, a custom token, submodules, PR-head interpolation, a PAT, a write
scope on the trusted audit, an unprotected signing group, cancellable signature writes, and a reintroduced CLA Assistant). The guard
rejects every one, and it passes on the real workflows.

## App-bound publication (prepared, default unchanged)

The engine can publish the result as a check run named `CLA v2 / agreement`, created with a GitHub App installation token
(`CLA_PUBLISH=check` or `both`, `CLA_CHECK_TOKEN`). The default remains the commit status, so nothing changes until the owner creates the
App. Without the token the engine stops; an `error` result is published as failure. `tests/test_cla_app_check.py` covers 8 cases.
The administrative steps are in `docs/ci/cla-app-configuration.md`.

## Verification

- Hosted, enforcement job (dispatch run 47378603416, head `405f733`): the protected fetch step and the engine step succeeded, and
  `CLA v2 / agreement` = success. That run used the earlier fetch implementation.
- Local: guard passes; 71 CLA tests pass (engine, evidence, shadow, presentation, checkout security, App publication).
- Automatic `pull_request_target` execution is not verified: it fails at startup until the repository policy above is set.

## Evaluation gate

- The engine's agreement tests pass: a verified contributor is approved, an unsigned contributor is blocked, tampered evidence is
  rejected, and an API failure posts an error status.
- The App-bound publication tests pass: the default channel is the status; the check channel posts a check run named like the
  required context; `error` maps to failure; a missing App token stops the job; the token never appears in the payload.

## Human approval gate

Pending. No approval is claimed. The owner decides:
1. The repository Actions policy that allows `pull_request_target` for the two CLA workflows (administrator action).
2. Whether to create the App and enable `CLA_PUBLISH=both`, per `docs/ci/cla-app-configuration.md`.
3. Whether the ruleset binds `CLA v2 / agreement` to the App (not applied here).
