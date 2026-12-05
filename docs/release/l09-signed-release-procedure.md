# L09: signed release artifacts (procedure)

Status: the keyless path is validated on a candidate (not a production release). Production signing requires the owner's decisions below.

## Validated on the candidate (no publication)
- Revision `606174f6788d4255131031e5b8623b18c7d90221`, `keyless-signing-ci.yml` run `47556579894` (workflow_dispatch, 2026-12-05).
- build, attest and verify jobs: success. Artifacts: `aigov_audit` (embeds revision, `v0.4.0-rc.1`), wheel `aigov_py-0.4.0rc1`, sdist, two SBOMs, `SHA256SUMS`.
- `gh attestation verify` succeeded for all six artifacts against signer `keyless-signing-ci.yml` and the source commit.
- Negative controls refused: a modified `SHA256SUMS`, a binary with another source commit, a binary with another signer workflow.
- Offline checks (`scripts/release/verify_release_provenance.py --revision 606174f…`) returned `ok`.

## Production prerequisites (owner decisions)
1. Merge `release-provenance.yml` to `main` (the default branch). Without it, `workflow_dispatch` cannot run.
2. Choose the signing mechanism: keyless (recommended, no key to store) or a production key with custody and rotation rules.
3. Name the release revision (a commit on `main`, not a branch).
4. Approve the publication step separately. This procedure does not publish.

## Procedure after approval
1. Run `release-provenance.yml` (workflow_dispatch) on the approved revision. Its build job uses `SOURCE_REVISION`, `SOURCE_DATE_EPOCH` and `AIGOV_BUILD_REVISION`.
2. Record: the run id, the revision, `SHA256SUMS`, and the digest of each artifact.
3. Verify independently on a machine that did not build: `python3 scripts/release/verify_release_provenance.py --dist <dir> --revision <sha> --identity AIGovDev/aigov-core .github/workflows/release-provenance.yml` and `gh attestation verify <file> --repo AIGovDev/aigov-core --signer-workflow AIGovDev/aigov-core/.github/workflows/release-provenance.yml --source-digest <sha>`.
4. Negative controls: a modified file, a wrong revision and a wrong signer workflow must all fail.
5. Only then close L09 with the run id and verifier output.

## Rollback
A release that fails verification is not published. Delete the run artifacts and record the attempt.

## Limits
- The candidate run is disposable CI evidence, not a production release.
- Production release needs the owner's approval for the merge to `main`, the tag and the publication.
