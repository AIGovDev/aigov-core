# T14: revision-pinned staging deployment (prepared, not run)

Status: the live deployment cannot be tied to a commit by read-only checks. This is the procedure for an approved redeploy. It changes Railway, so it needs explicit owner approval.

## Read-only evidence collected (2026-12-05)
- Railway deployment `02ebb75b-08c3-4a04-aaff-674654b30703` (SUCCESS, 2026-11-24T09:36:18Z), image digest `sha256:c8ccb678fc9bf5524a221ed54f1702056981d66962058d787a7716c528bee74f`, build from `rust/Dockerfile`, no source commit in the metadata.
- The live service `https://audit-staging-96c34140.up.railway.app`: `/health` returns `{"ok":true}`; `/ready` returns ready with database and ledger checks; the root returns `service: aigov`, `version: 0.2.1`. No commit or digest is exposed.
- Version 0.2.1 is shared by many commits (from `ab57aff` to `d5dce4c`). Candidate `dee3137` (2026-11-24 09:35:56Z) declares 0.2.1 and was committed 22 seconds before the deployment. This is not evidence.

## Procedure (approved redeploy)
Inputs: a commit on `staging` with every check run green; the owner's approval naming that commit.
1. Build the image from that commit with `AIGOV_BUILD_REVISION=<full sha>` (the `staging-deploy.yml` build job does this); record the digest.
2. Verify the image before deploy: `docker run --rm <image> aigov_audit --version` must print the revision; run the container tests (`tests/test_container_runtime.py`).
3. Publish the digest to GHCR (existing `staging-deploy.yml` publish step); do not deploy a tag.
4. Railway (owner, or with approval): point the `audit` service of `aigov-staging/staging` at the digest. Confirm the new deployment is `SUCCESS` and record its id.
5. Health: `GET /health` returns `{"ok":true}`; `GET /ready` returns `ready: true`.
6. Provenance: the service must report the revision (requires the binary to expose `AIGOV_BUILD_REVISION`; check this in step 2 before approving). Then run `scripts/staging_policy_verify.py` in live mode against the URL and record the output with the commit.

## Verification commands (read-only after deploy)
- `railway deployment list -p aigov-staging -e staging -s audit --limit 5 --json`
- `curl -s https://audit-staging-96c34140.up.railway.app/health`
- `curl -s https://audit-staging-96c34140.up.railway.app/ready`

## Rollback
Point the service back to digest `sha256:c8ccb678…` (deployment `02ebb75b`) in the Railway console or with the approved command. Keep the failed deployment's logs.

## Limits
- Not done: no Railway change, no new service, database or volume.
- If the revision cannot be exposed by the binary, the live check can only prove a digest, not a commit.
