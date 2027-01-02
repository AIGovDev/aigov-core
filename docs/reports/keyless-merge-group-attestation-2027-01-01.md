# Keyless attestation in the merge queue (2027-01-01)

## Summary

The keyless signing workflow (`keyless-signing-ci.yml`) already builds disposable release artifacts, attests them with Sigstore via the GitHub OIDC token, and verifies every artifact against the workflow signer and source commit, including three negative controls. Fork `pull_request` runs cannot obtain `ACTIONS_ID_TOKEN_REQUEST_URL`, so #753 made the OIDC-dependent `attest`/`verify` jobs skip honestly on forks while keeping them mandatory for same-repository PRs and `workflow_dispatch`.

Maintainer review on #753 asked for the full keyless path to be verified in an appropriate trusted context without weakening the trust boundary. The GitHub merge queue is exactly such a context: `merge_group` runs execute in the upstream repository with OIDC available. This change adds the `merge_group: checks_requested` trigger with `branches: [staging]` (matching the existing `pull_request` branch filter) and makes the `attest` job's trust condition explicit. Review on #756 requested this branch scope so the trusted attestation context does not expand to merge queues targeting other branches.

## Behavior after this change

| Context | Build | Attest (OIDC) | Verify |
|---|---|---|---|
| Fork `pull_request` | runs | skipped (no OIDC token by platform design) | skipped with its dependency |
| Same-repository `pull_request` | runs | runs | runs |
| Merge queue (`merge_group`) targeting `staging` | runs | runs (upstream trusted context) | runs |
| Merge queue (`merge_group`) targeting another branch | does not run | does not run | does not run |
| `workflow_dispatch` | runs | runs | runs |

The condition is written as an explicit allow-list of trusted events/contexts rather than a broad "not a fork PR" negation, so a newly added event cannot accidentally gain OIDC attestation. The `merge_group` trigger is scoped with `branches: [staging]`, matching the existing `pull_request` scope, so a merge queue targeting another branch does not run this workflow and does not receive the OIDC-backed attestation path.

## Cost / scope note

`merge_group` events do not support the `paths` filter, so the queue runs this workflow for every queued group targeting `staging`, including docs-only groups. The workflow is non-required and produces disposable artifacts only; maintainers who prefer lower queue cost can later add a lightweight change-detection job and gate the heavy build on it. This PR intentionally keeps the change minimal and consistent with the repository's existing merge-queue convention.

## Files changed

| File | Change |
|------|--------|
| `.github/workflows/keyless-signing-ci.yml` | Add `merge_group: types: [checks_requested]` with `branches: [staging]`; replace the negation-based attest `if` with an explicit trusted-context allow-list (`merge_group`, `workflow_dispatch`, same-repo `pull_request`); update comments. |
| `docs/reports/keyless-merge-group-attestation-2027-01-01.md` | This report. |

No signing keys, release artifacts, required-check definitions, or branch-protection settings are changed. The workflow remains non-required; this change only gives the queue a real attestation/verification signal.

## Verification

- Workflow YAML parses; the `on:` block contains `merge_group` with exactly `{types: [checks_requested], branches: [staging]}`, matching the `pull_request` branch filter `[staging]`, and the attest condition parses as a single folded expression.
- `python scripts/gate_reports.py`: passed with this report present.
- `python scripts/validate_docs_links.py`: passed.
- The existing merge-queue readiness test enumerates required-check workflows only; `keyless-signing-ci.yml` is intentionally not a required check, so no required-check contract changes.

Not yet observed: an actual `merge_group` run of this workflow. That can only be produced by the maintainer merge queue after merge; the pull-request CI on this head exercises the fork/same-repo path only. The first queued group should show `build`, `attest`, and `verify` all succeeding, including the three negative controls.

## Evaluation gate

Status: pass for static validation and workflow-contract consistency. Real queue-run evidence is pending the first merge-group execution and is not claimed in advance.

## Human approval gate

Status: pending maintainer re-review after the #756 scope correction that adds `branches: [staging]` under `merge_group`. The queue-cost trade-off for groups targeting `staging` remains as stated above; a path-aware gate can still be added later if maintainers prefer it.

Reviewer: pending.
