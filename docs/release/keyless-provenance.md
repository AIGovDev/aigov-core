# Keyless release provenance: what it establishes and how to check it

Status: **prepared, not run on GitHub.** `.github/workflows/release-provenance.yml` runs only on manual dispatch. It publishes nothing and
creates no signing key. Its offline steps were run in a clean clone of the committed head (see the checklist, R11). The signer-identity check
has not run.

## What the workflow does

Two jobs.

1. `build` (read-only permissions). Checks out the commit, builds the Core binary with the commit's SHA embedded
   (`AIGOV_BUILD_REVISION`, reported by `GET /health` as `build_revision`), builds the wheel and a deterministic sdist, generates and
   validates the CycloneDX SBOMs (each records the source revision), writes `SHA256SUMS` over every release file, and runs the offline
   verifier (`scripts/release/verify_release_provenance.py`). It uploads the candidate for review. The upload is not a release.
2. `attest` (id-token and attestations write, nothing else). Downloads the candidate, attests the build provenance of the binary, the wheel,
   the sdist, the SBOMs and `SHA256SUMS` (`actions/attest-build-provenance`, Sigstore keyless), and then checks each file with
   `gh attestation verify` against this workflow as the signer.

Every third-party action is pinned to a full commit SHA. The workflow-level permission is `contents: read`.

## What the offline verifier establishes

`scripts/release/verify_release_provenance.py --dist DIR --revision SHA [--statement FILE]`:

- the file set: `SHA256SUMS` lists every file in the release directory and nothing else, paths are relative and stay inside the directory,
  and each digest matches;
- the required artifacts are present (the Core binary, both SBOMs);
- the Core binary embeds the source revision;
- both SBOMs validate (CycloneDX 1.5; the Rust components equal `Cargo.lock`) and each records the same source revision;
- with a provenance statement: an in-toto statement with a SLSA v1 predicate, a subject for every release artifact with the matching sha256,
  and the source commit in `resolvedDependencies[].digest.gitCommit`.

The verifier's negative controls are in `python/tests/test_release_provenance_verifier_dpv.py` (18 tests, one per property).

## How a consumer checks an approved release (online)

```sh
gh attestation verify dist/aigov_audit --repo AIGovDev/aigov-core \
  --signer-workflow AIGovDev/aigov-core/.github/workflows/release-provenance.yml
python3 scripts/release/verify_release_provenance.py --dist dist --revision <commit>
curl -s https://<core>/health    # build_revision must equal <commit>, when the Core was built by this workflow
```

The attestation proves which workflow, repository, and commit produced the bytes. The verifier proves the bytes match the checksums, the SBOMs
and the revision. Neither proves that the commit is correct, reviewed, or deployed.

## Limitations

- Nothing has been attested on GitHub. No attestation exists for any build.
- The signer-identity check (`gh attestation verify`) runs only inside the workflow. It has not run.
- Keyless signing depends on the Sigstore public-good instance and on GitHub's OIDC issuer. Their availability and trust roots are outside this
  repository.
- No production signing key exists. The ephemeral-key signing tooling (`scripts/release/release_signing.py`) refuses production-looking key file
  names and is tested only with test keys.
- The staging deployment predates this workflow and has no attestation (checklist, T14).
