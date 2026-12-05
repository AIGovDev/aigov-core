# Owner approval request (2026-12-05)

Each item lists exactly what will be done, the cost, the risk and the rollback. Nothing below is done until the owner approves it in writing.

## A. Staging ruleset, phase 0 (urgent: staging is blocked)
Status: #568 was merged into staging at `b267bc66e9175409081dcad9cbd454d6a1d81796` (19:38:43Z, by the owner). The staging ruleset still requires `CLA v2 / agreement`, which the merged engine no longer publishes, so new pull requests into staging cannot merge.
- Change: replace `CLA v2 / agreement` with `CLA / agreement`; add `compliance-gate`, `integration-gate`, `security-gate`. Keep the other 21 contexts. Result: 25 contexts. Body: `docs/ci/ruleset-staging-phase0.json`.
- Command (not run): `gh api -X PUT repos/AIGovDev/aigov-core/rulesets/18716264 --input docs/ci/ruleset-staging-phase0.json`
- Cost: none. Risk: a required context that is not reported blocks merges (fail-closed). Rollback: restore the saved body `ruleset-staging-current.json` from the same ruleset id.
- Main ruleset: do not change until the workflows exist on `main` (they do not yet).

## B. CLA validation after the ruleset change
- Use two test accounts (one signed, one unsigned) on a test pull request into staging. Expected: unsigned → `CLA / agreement` failure; signed → success.
- Then remove the CLA Assistant app installation (owner, external). Then decide when to delete `cla-audit.yml`.
- Cost: none. Risk: low; test accounts only. Rollback: close the test pull request.

## C. T09 Docker recovery
- Current (read-only, 2026-12-05): socket answers `/_ping` and `/version` (29.6.2). Host disk: 4.4 GiB free. Docker VM image `Docker.raw`: 460 GB logical, 9.7 GB on the host.
- Needed for the recovery: about 25 GB of free space (external disk recommended) for the `Docker.raw` copy and the logical PostgreSQL backups.
- Owner decisions: (1) provide an external disk with at least 25 GB free; (2) approve stopping Docker Desktop for the copy; (3) approve one Docker Desktop restart; (4) approve starting the two exited containers only if needed.
- Cost: $0. Risk: the two PostgreSQL data volumes are the only copy of their data; their ownership must be confirmed before any change. Rollback: restore the `Docker.raw` copy (its SHA-256 is recorded first).
- Not approved here: any `docker volume rm`, `docker system prune`, or deletion of other sessions' data.

## D. T12 and T13 independent validation (GCP, project `aigov-487418`)
- Read-only findings: project ACTIVE; Compute Engine API **not enabled**; caller has `compute.instances.create`, `compute.instances.delete`, `serviceusage.services.enable`. The local `gcloud` CLI is not installed (credentials exist).
- Topology: `aigov-val-core-a` (e2-standard-4, runs the T12 suite and is Core host A), `aigov-val-core-b` (e2-medium, Core host B), `aigov-val-etcd-c` (e2-small, etcd tie-breaker), `aigov-val-pg` (Cloud SQL PostgreSQL 16, private IP only). Scripts: `scripts/infra/gcp/provision.sh` and `teardown.sh` (dry run by default).
- Cost: estimate only, verify in the billing console before approval: about USD 2 to 5 for an 8-hour session including the database. No quote.
- Steps needing approval: (1) enable APIs; (2) create network, firewall and database; (3) create the three VMs; (4) run the validation; (5) teardown.
- Risk: billable resources; the database and VMs must not be reachable from the internet; SSH only through IAP. Rollback: `CONFIRM_TEARDOWN=yes-delete-validation-resources scripts/infra/gcp/teardown.sh`.
- Important: the external-host test covers concurrent authorization only. Partition, failover, fencing and recovery across separate hosts are not implemented (see `docs/operations/gcp-independent-validation-plan.md`). T13 cannot close on provisioning alone.

## E. T14 staging provenance
- Read-only: the live service reports `version 0.2.1` only; no commit or digest. The 2026-11-24 deployment has no source commit in its metadata. Candidate `dee3137` is unconfirmed.
- Approval needed for a revision-pinned redeploy (a Railway change): see `docs/operations/staging-revision-pinned-deploy.md`. Cost: the existing service plan. Rollback: redeploy the previous image digest `sha256:c8ccb678…`.

## F. L09 signed release artifacts
- Validated on candidate revision `606174f` (run 47556579894, keyless path): all artifacts attested and verified; negative controls refused.
- Needed to produce a production release: merge `release-provenance.yml` to `main` (a merge to the default branch), then run it on a release revision. Owner decision: keyless (recommended) or a production key. See `docs/release/l09-signed-release-procedure.md`.
- Not approved here: merge to `main`, tag, publication.

## G. L07 and L10 (decisions only)
- L07: close issue #501 after L06 acceptance. L10: production deployment. Neither is prepared to run.
