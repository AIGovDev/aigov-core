# Keyless release provenance: what it establishes and how to check it

Status: **prepared, not run.** `.github/workflows/release-provenance.yml` runs only on manual dispatch. It publishes nothing, creates no
signing key, and needs owner approval before its first run. Its action references must be pinned to commit SHAs before that run.

## What a run produces

- The Core binary (`aigov_audit`) built with `AIGOV_BUILD_REVISION` set to the source commit. `GET /health` reports that revision.
- The Python wheel and a deterministic sdist (`scripts/repack_sdist_deterministic.py`, timestamps from the commit).
- `SHA256SUMS` over the binary, and SBOMs (`scripts/sbom/`), validated against the lockfile.
- A build attestation for the binary, wheel, and sdist (`actions/attest-build-provenance`). It is a Sigstore keyless attestation: the signing
  identity is the workflow run's OIDC identity, not a key in the repository.

## How to verify (for a consumer, after an approved run)

```sh
gh attestation verify dist/aigov_audit --repo AIGovDev/aigov-core \
  --signer-workflow AIGovDev/aigov-core/.github/workflows/release-provenance.yml
sha256sum -c SHA256SUMS
curl -s https://<core>/health    # build_revision must equal the attested source commit
```

The attestation proves which workflow, repository, and commit produced the bytes. It does not prove that the commit is correct, reviewed, or
deployed. The health check ties a running Core to the commit only if that Core was built by this workflow.

## Limitations

- Nothing has been signed or attested in this pass. No attestation exists.
- The action references are not yet pinned to SHAs.
- Keyless signing depends on the Sigstore public-good instance and on GitHub's OIDC issuer. Their availability and trust roots are outside this repository.
- The existing staging deployment (2026-11-24) predates this workflow and has no attestation (see the checklist, T14).
