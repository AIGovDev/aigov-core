# CLA: App-bound check, administrative configuration

Status: prepared, not applied. Nothing here changes a ruleset, a key, or an installation. Each step is an owner action.

## Why an App

`CLA / agreement` (formerly `CLA v2 / agreement`, renamed by PR #568) is currently a commit status posted with the workflow token. A commit status has no GitHub App identity, so a
ruleset cannot bind it to the verifier (`integration_id: any`). A check run created with a GitHub App installation token has the App
identity, so the ruleset can require that App.

The engine supports this now, behind a switch that defaults to the current behaviour:

- `CLA_PUBLISH=status` (default): commit status only, as today.
- `CLA_PUBLISH=check`: check run named `CLA / agreement`, created with `CLA_CHECK_TOKEN`. An `error` result is published as failure.
- `CLA_PUBLISH=both`: both, for the migration period.

Unknown modes, and `check` or `both` without `CLA_CHECK_TOKEN`, stop the job. The engine never falls back silently.

## 1. Create the App (owner)

- Owner: the organisation `AIGovDev`.
- Name: chosen by the owner (for example `aigov-cla-verifier`).
- Repository access: only `AIGovDev/aigov-core`.
- Permissions, minimum:
  - Checks: read and write (publish the check run).
  - Pull requests: read.
  - Issues: read (comment events for re-checks).
  - Contents: read and write (the signature branch `cla-signatures` only; protect that branch so only this App can write to it).
  - Statuses: write, only while `CLA_PUBLISH=both` is in use.
- Events: none needed; the workflow supplies them.
- Generate one private key. Keep it out of this repository and out of logs.

## 2. Store the credentials in a protected environment (owner)

- Environment: `cla-verifier`, with required reviewers and a deployment branch rule that allows only `staging`.
- Secrets in that environment: `CLA_APP_ID` (the App ID) and `CLA_APP_PRIVATE_KEY` (the key). The key is never a repository secret.

## 3. Workflow change (to apply after the App exists)

The enforcement job declares the environment, then exchanges the App key for a short-lived installation token. It uses a pinned action
(`actions/create-github-app-token`, `v3.4.0`, commit `f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc`):

```yaml
    environment: cla-verifier
    steps:
      - name: Create the App installation token
        id: app
        uses: actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0
        with:
          app-id: ${{ secrets.CLA_APP_ID }}
          private-key: ${{ secrets.CLA_APP_PRIVATE_KEY }}
          owner: AIGovDev
          repositories: aigov-core
      # ... the existing protected-staging checkout, unchanged ...
      - name: Execute first-party CLA
        env:
          GH_TOKEN: ${{ github.token }}
          CLA_CHECK_TOKEN: ${{ steps.app.outputs.token }}
          CLA_PUBLISH: both
          # the other variables are unchanged
```

Why the environment matters: a job that declares `environment: cla-verifier` cannot read the key unless the environment's rules pass, so
a pull request cannot obtain the App token on its own. Confirm that the protected-environment rules are enforced for pull-request
events before enabling this.

## 4. Migration order (no gap in enforcement)

1. Create the App and the environment; store the secrets (owner).
2. Merge the workflow change above with `CLA_PUBLISH=both`. The status and the check run are both published.
3. On a test pull request, confirm a check run named `CLA / agreement` exists, created by the App (`app.slug` in the check run).
4. Owner changes the rulesets so `CLA / agreement` is bound to the App's integration ID. The ruleset change is not made by this repository.
5. Set `CLA_PUBLISH=check`, and remove the status publication once step 4 is confirmed.

Rollback: restore `CLA_PUBLISH=status` and the ruleset's `integration_id: any`.

## 5. What this does not change

- The trigger model, the protected-staging checkout, the permissions of the enforcement job, and the signature rules are unchanged.
- The repository event policy for `pull_request_target` is still required for automatic execution; see the report in `docs/reports/cla-first-party-fetch-2026-12-04.md`.
