# Hugging Face Space OIDC publishing change

Date: 2026-11-29  
Change: Replace the long-lived Hugging Face write-token secret in the evidence-viewer publishing workflow with a GitHub Actions OIDC publisher scoped to the target Space.

## Scope

The Space owner confirmed the existing public Space URL under the personal account `MonikaDvorackova`: `https://huggingface.co/spaces/MonikaDvorackova/aigov-core-evidence-viewer`. This follow-up corrects the earlier organization target; it does not claim the workflow has successfully published or verified the deployed page.

The workflow validates that the canonical viewer and packaged Space match, runs the Python package test and JavaScript chain verification, then uploads the packaged static viewer to the fixed Space. It is triggered by relevant changes on `staging` and supports manual dispatch.

This report covers the CI-to-Hugging-Face publishing identity only. It is not an independent security audit and does not verify the deployed Space.

## Trust boundaries and controls

- GitHub Actions is the OIDC identity provider; the Hugging Face Hub validates the workflow identity claims.
- The workflow requests `id-token: write` only at job scope and requests no repository write permission.
- The intended trusted-publisher claims are pinned to repository `AIGovDev/aigov-core`, branch `staging`, and workflow `.github/workflows/sync-huggingface-space.yml`.
- `HF_OIDC_RESOURCE` identifies only `spaces/MonikaDvorackova/aigov-core-evidence-viewer`. Hugging Face's exchanged credential is short-lived and repository-scoped.
- The upload target is fixed and checked against `MonikaDvorackova/aigov-core-evidence-viewer`.
- No long-lived Hugging Face credential is stored in GitHub Actions or in the repository.
- The workflow does not configure Trusted Publishers or create the Space. Those are one-time owner actions; the Space must exist first.

## Security properties and limits

OIDC limits credential persistence and narrows the Hub credential to the configured Space. It does not protect against a compromised authorized GitHub workflow, a compromised dependency/action, an overly broad publisher claim, or a compromised Hugging Face organization account. The publisher claims must remain pinned as documented. A successful upload establishes that GitHub Actions uploaded these files; it does not establish that evidence records describe factual events, identify a signer, or demonstrate legal compliance.

## Verification

Before upload, the workflow runs:

- `python3 scripts/prepare_hf_space.py --check`
- `python3 -m unittest python.tests.test_hf_space_package -v`
- `node examples/reconstructible-agent-demo/viewer/test_hash_chain.mjs`

At report creation, the follow-up PR check run had not completed. Results must be taken from checks attached to the final PR head SHA; no pass is claimed here. In a live browser on 2026-11-29, the public Space URL resolved and showed status `Running`, but the embedded app was Hugging Face's default “Welcome to your static Space!” placeholder. Therefore the viewer package is not yet verified as deployed. Deployment requires a successful workflow run followed by public browser verification.

## Remaining verification gaps

- No independent assessment of the GitHub-to-Hugging-Face OIDC configuration has been performed.
- The live publisher claim match and target Space permissions have not yet been exercised.
- The public Space page exists under the personal account, but the viewer package upload has not yet completed.
- The hosted Space and mobile rendering have not yet been verified.

## Evaluation gate

No model evaluation, policy outcome, or production governance decision is changed by this publishing workflow. Publication is gated on the package synchronization check, viewer hash-chain regression test, and successful exact-head CI. At the time of this report, the CI results were pending; this section does not claim they passed.

## Human approval gate

The public Static Space exists under `MonikaDvorackova`. The Hub owner must confirm that the narrowly scoped Trusted Publisher claims match the workflow. The AIGov Core follow-up PR remains subject to maintainer review and merge approval. Neither the publisher claim match nor PR merge is claimed complete in this report.
