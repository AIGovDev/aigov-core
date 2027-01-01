# smolagents pin alignment audit (2027-01-01)

## Summary

The `agent-reference` extra in `python/pyproject.toml` pinned `smolagents==1.26.1`, while the operational workflows, README and install guidance standardised on `smolagents==1.26.0`. A clean extra install therefore resolved a different version from the one CI validated, and the customer-pilot validation step had to downgrade the extra after installation.

This change aligns the extra to `smolagents==1.26.0`, adds a regression test that treats the extra as the canonical pin and checks every operational pin, wires that test into the pull-request Python smoke gate, formats it with the repository's Ruff configuration, and makes the keyless-attestation workflow's fork trust boundary explicit without weakening any gate in trusted contexts.

## Files changed

| File | Change |
|------|--------|
| `python/pyproject.toml` | Align the `agent-reference` extra to `smolagents==1.26.0` (the version used by CI and current docs). |
| `python/tests/test_smolagents_pin_alignment.py` | New regression test: canonical extra pin, every operational pin matches, historical reports keep the version they observed, and a mismatched pin is detected by the negative control. Formatted with Ruff. |
| `.github/workflows/python-aigov.yml` | Run the new pin-alignment test in the PR `python-smoke` pytest list and include it in the Ruff check/format lists, so future pin drift fails on pull requests instead of only in nightly/release runs. |
| `.github/workflows/keyless-signing-ci.yml` | Skip the OIDC-dependent `attest` job (and its dependent `verify` job) only for `pull_request` runs originating from forks, where GitHub does not expose `ACTIONS_ID_TOKEN_REQUEST_URL`. Same-repository PRs and `workflow_dispatch` keep the full keyless attestation and verification path. |
| `docs/reports/smolagents-pin-alignment-audit-2027-01-01.md` | This report. |

## Root cause and evidence

- `python/pyproject.toml` was the only operational source still declaring `smolagents==1.26.1`; `.github/workflows/agent-reference.yml`, `.github/workflows/release-validation.yml`, `README.md` and the current install guidance use `1.26.0`.
- The new test reads the canonical pin from `python/pyproject.toml` and asserts every operational file matches. Historical reports under `docs/reports/`, the crypto-agility plan and the Hugging Face reproduction note are intentionally treated as historical evidence: they keep the version they actually observed and are not rewritten.
- The failing `compliance / report_gate` check was the repository's own policy working as designed: the change touches `python/` and `.github/workflows/`, so the compliance workflow classifies it as core-affecting and requires a `docs/reports/*.md` change in the same head. This report satisfies that requirement; the downstream `report_content`, `make_verify`, `evidence_pack`, `upload_evidence_packs` and `compliance-gate` jobs are expected to proceed once their upstream gates pass.
- The failing `keyless-signing-ci / attest` check was a fork trust-context limitation, not a missing workflow permission. The workflow already declares `id-token: write` and `attestations: write` on the `attest` job, but the run was triggered from the `EslaM-X/aigov-core` fork, and the job log shows `Unable to get ACTIONS_ID_TOKEN_REQUEST_URL env variable`. GitHub does not issue the OIDC token for fork-originated `pull_request` runs. Re-running the same fork-context job cannot supply the missing token. The added condition uses the same fork guard already present in `expansion-argocd-live.yml`, `expansion-flux-live.yml` and `expansion-backstage-dry-run.yml`.

## Verification

Local checks performed on the change head:

- The three pin-alignment test functions were executed directly (the repository `conftest.py` imports the Unix-only `fcntl` module, so the full pytest entry point cannot start on this Windows host): all 3 tests passed, including the mismatch negative control.
- `ruff format` and `ruff check` on `python/tests/test_smolagents_pin_alignment.py` (Ruff 0.17.8, matching the `ruff>=0.17.8` requirement): formatted and all checks passed.
- `python scripts/gate_reports.py`: passed with this report present (both required headings included).
- `python scripts/validate_docs_links.py`: no repository-local link errors from this change.
- Both edited workflow YAML files parse successfully.

Independent verification reported on the pull request by `@hummbl-dev` on Linux (Python 3.12.16, `smolagents==1.26.0`, commit `e4e5c49`): the pin inventory is complete and `26 passed` across the pin-alignment, release-consistency, adapter, repo-hygiene, CI-coverage and docs-link tests, with `ruff check` passing. The CI-wiring and formatting follow-up suggestions from that review are applied in this change set.

Not run locally: the full Python suite, the Rust build, Docker smoke tests and hosted CI. Hosted CI on this pull request head is the merge authority.

## Security gate statement

No existing security, provenance, attestation or compliance gate is removed or weakened. The keyless attestation path remains exactly as before for trusted contexts (same-repository pull requests and manual dispatch); the only behavioural change is that fork pull requests no longer produce a guaranteed-impossible OIDC failure, and instead skip the OIDC-dependent jobs while the build and all other gates still run. Maintainers can additionally run the keyless workflow in a trusted context (or move the branch into the upstream repository, since maintainer edits are allowed) if an attestation for this exact commit is desired before merge.

## Evaluation gate

Status: pass for the local checks listed above. Hosted CI on the final pull request head is the authority for merge.

## Human approval gate

Status: pending maintainer review. The workflow-scope adjustment in particular should be confirmed against the repository's intended fork trust boundary.

Reviewer: Monika Dvořáčková
