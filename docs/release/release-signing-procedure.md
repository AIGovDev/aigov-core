# Release signing and independent verification procedure (L09)

Status: **procedure only. No production signing key exists and none was created.** The owner has not approved production key creation. This document describes the keyless path that needs no persistent key, the verification steps, and the decision that remains for the owner.

## 1. Principles

- No long-lived private key is stored in the repository, in CI secrets, or on a developer machine for release signing.
- Signing identity comes from the CI workflow itself (GitHub OIDC with Sigstore keyless signing, via `actions/attest-build-provenance`), pinned to a commit SHA, and recorded in the transparency log.
- A release is verified from its artifacts by someone other than the builder, on a machine that is not the build machine.
- Disposable CI artifacts (already verified: the keyless signing check on CI) are not production releases.

## 2. Build (release-provenance workflow, prepared; not yet runnable)

`.github/workflows/release-provenance.yml` is manual-dispatch only and needs to be on the default branch to run. Its steps:
1. Checkout at the release commit, with full history (`fetch-depth: 0`).
2. Set `SOURCE_REVISION` (full SHA) and `SOURCE_DATE_EPOCH` (commit time) so the build is reproducible.
3. Build the Core with `AIGOV_BUILD_REVISION=<full SHA>` (the binary then embeds the revision).
4. Build the Python wheel and sdist; repack the sdist deterministically.
5. Generate the CycloneDX SBOMs for Rust and Python, each recording `aigov:source-revision`.
6. Write `SHA256SUMS` listing every release file and nothing else.
7. Attest build provenance for each artifact (job `attest`, the only job with `id-token: write` and `attestations: write`).

Artifacts are uploaded for review only; **the workflow publishes nothing.** Publishing a release is a separate owner action.

## 3. Verification (independent of the builder)

Run on a verifier machine that did not build the release. Inputs: the artifact directory, the release commit SHA, the provenance statement, and the repository's signer workflow identity.

```text
python3 scripts/release/verify_release_provenance.py \
  --dist <release-dir> \
  --revision <full-release-commit-sha> \
  --statement <provenance-statement.json> \
  --identity AIGovDev/aigov-core .github/workflows/release-provenance.yml
```

Offline checks (always run):
1. `SHA256SUMS` lists every file in the directory and nothing else; every digest matches.
2. The Core binary embeds the full source revision.
3. Both SBOMs validate and record the same revision.
4. The provenance statement has a subject for every artifact with a matching SHA-256, and records the source commit.

Online check (`--identity`): `gh attestation verify` for each artifact against the expected signer workflow. It proves the Sigstore identity and the workflow run.

Exit code 0 means every check passed; every failure is printed as FAIL. Record the output, the verifier machine, its date, and the commit.

## 4. What was checked in this pass (2026-12-03)

- Two independent runners produced identical digests for all 18 files of the reproducible image and binary set (run 46967165109, commit `cbd55b6`).
- The offline verifier on those artifacts fails as expected for a non-release build: no SBOM; the binary does not embed the revision. This is evidence that the verifier rejects non-release artifacts, not evidence that a release is verified.
- The release-provenance workflow was not run: it is not on the default branch.

## 5. Owner decisions

1. **Keyless only (recommended for now):** releases are signed by the CI identity; verification uses the signer-workflow identity. No key to manage. Requires merging `release-provenance.yml` to the default branch (owner decision, not approved in this pass).
2. **Long-lived production key (not approved):** would need a key custody decision (KMS or HSM), a named key owner, rotation and revocation rules, and an offline backup procedure. Cost depends on the key service (not quoted). Not created.
3. **Who may publish** a verified release: owner decision.

## 6. Teardown and rollback

- A release that fails verification is not published; the artifacts are deleted from the workflow run and the attempt is recorded.
- Attestations are recorded in the repository's attestation store; a bad attestation is reported to the owner and is not edited.
