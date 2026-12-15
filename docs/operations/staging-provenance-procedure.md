# Staging provenance: a non-invasive check

Status: **BLOCKED** until an authorized staging endpoint and an expected commit and image digest are provided.
Nothing in this procedure deploys, writes, or reads secrets. Railway is not an approved path for this check.

## What the check proves, and what it does not

- Proves: the Core binary answering on the staging endpoint reports the `build_revision` you expect (`/health`).
- Does not prove: which container image digest is running, that the image was built from that commit by the approved
  workflow, or that the running policy bundle is the reviewed one. The live path of
  `scripts/staging_policy_verify.py` compares `build_revision` only. Its `--image` and `--manifest` options belong to the
  local container target and the prepare step, not to a live digest comparison.

## Inputs (all required)

1. `STAGING_BASE_URL`: the approved staging HTTPS endpoint (provided by the owner; it is not discovered by this repository).
2. `EXPECTED_SHA`: the 40-character commit that the reviewer approved for staging.
3. `EXPECTED_DIGEST`: the image digest from the approved staging deploy record. Not available today; without it the
   provenance gate stays open.

## Procedure

```sh
# 1. Confirm the expected SHA is a full 40-character commit that exists in the repository
git rev-parse --verify "${EXPECTED_SHA}^{commit}"

# 2. Read the live revision (public health endpoint, no credentials)
curl --fail --silent --show-error "${STAGING_BASE_URL}/health"

# 3. Run the verifier's live revision check; it must record "passed" for live.build_revision
python3 scripts/staging_policy_verify.py --require-live --base-url "${STAGING_BASE_URL}" \
  --expected-build-revision "${EXPECTED_SHA}" --skip-local --out artifacts/staging-verify/provenance.json

# 4. Negative control: a different full SHA must be recorded as "failed"
python3 scripts/staging_policy_verify.py --require-live --base-url "${STAGING_BASE_URL}" \
  --expected-build-revision "0000000000000000000000000000000000000000" --skip-local --out /tmp/provenance-negative.json
```

Step 3 must show `passed`; step 4 must show `failed`. Record the JSON files, the timestamp, and the deployed
`build_revision` in the PR. Do not record any API key or secret.

## Image digest

The digest must come from the approved deploy record (the image reference the platform reports for the running
service). This repository does not hold that record. Compare it with the digest in the staging deploy workflow's output
for `EXPECTED_SHA`. Until both values are available and equal, the image-provenance claim is not verified.

## Current state

- Live revision check exists and is unit-tested for match, mismatch, and absence (`python/tests/test_staging_policy_verify.py`).
- No staging endpoint is configured for this repository (`AIGOV_STAGING_BASE_URL` is unset), so the live check has not run
  against staging. The gate stays BLOCKED.
