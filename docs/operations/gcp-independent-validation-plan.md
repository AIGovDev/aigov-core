# T12 and T13: independent validation plan (GCP)

Status: planned, not provisioned. Owner actions for T12 and T13 are listed in `docs/release/final-acceptance-matrix-2026-12-05.md`. No separate approval record exists.

## Acceptance criteria (from the checklist and the infrastructure specification)
- T12: the VM is not GitHub-hosted and is provisioned for this purpose; the full Rust and Python suites pass on it at a named commit; the isolation test passes or its failure is diagnosed from the member logs; logs and environment records are kept.
- T13: Core processes on two separate hosts with separate kernels and filesystems; the managed database outside both; the external-host tests pass for concurrency, partitions, failover, fencing and recovery; every partition rule is recorded and removed; negative controls fail as expected.

## Findings (read-only, 2026-12-05)
- Project `aigov-487418` is ACTIVE. Compute Engine is not enabled; Cloud SQL and Service Networking are not confirmed enabled (the enabled list shows 23 services and none of them is compute or sqladmin).
- The caller can create and delete instances and enable services.
- Billing credits and quotas: not read (the billing permission check was rejected). The owner must confirm the free-trial or credit balance and the region quota before approval.

## Design (smallest topology that meets both criteria)
| Resource | Type | Role | Acceptance use |
|---|---|---|---|
| `aigov-val-core-a` | e2-standard-4, Ubuntu 24.04, 80 GB | T12 runner; Core host A | T12 suites; T13 host A |
| `aigov-val-core-b` | e2-medium, Ubuntu 24.04, 30 GB | Core host B | T13 host B (separate kernel) |
| `aigov-val-etcd-c` | e2-small, Ubuntu 24.04, 30 GB | etcd tie-breaker only | quorum for fencing |
| `aigov-val-pg` | Cloud SQL PostgreSQL 16, db-custom-1-3840, private IP, TLS | managed database outside both hosts | shared ledger |

The T12 VM is reused as Core host A, so the machines are not duplicated. Cost (2026-12-05, verified only in part):
- Cloud SQL db-custom-1-3840 (1 vCPU, 3.75 GiB): search results showed a vCPU rate of about USD 0.0413/h and a memory rate of USD 0.007/GiB-h, region not stated. Estimate: about USD 0.07/h, about USD 0.55 for 8 hours, plus storage and backups. The storage per-GB rate was NOT found; verify in the calculator.
- Compute Engine e2 VM rates were NOT verified. Verify in the calculator before approval.
- No public IP is planned for any VM or the database. Confirm the private-IP charges in the billing console.
- Credits: the billing account exists (currency CZK, open, linked to the project). Remaining credits were NOT visible through the APIs used here.
- Total: not computed as a number. Use the calculator with the four resources and the actual region before approval.

## Security
- No public IP on any VM; the database has a private IP only, no authorized networks, TLS required.
- SSH only through IAP (35.235.240.0/20). Internal traffic only within 10.50.0.0/24.
- Test credentials per run, generated and deleted after the run. No production keys, no staging secrets.

## Procedure (after approval)
1. `CONFIRM_PROVISION=yes-create-billable-resources scripts/infra/gcp/provision.sh` (creates the network, firewall, VMs and database).
2. Record machine identities: `gcloud compute instances describe` output, kernel (`uname -r`), `timedatectl` skew, and the database instance details.
3. On core-a: clone the repository at the frozen commit; `git rev-parse HEAD` must match. Run the `release-validation` commands: `cargo test --all --locked -- --test-threads=1` and the Python suite with its environment. Keep every log and exit code.
4. T13: start one Core per host (core-a, core-b) against the database; start etcd members m1 (core-a), m2 (core-b), m3 (etcd-c). Run `python/tests/test_distributed_external_hosts.py` with `AIGOV_TEST_EXTERNAL_HOSTS` and `AIGOV_TEST_EXTERNAL_DB_URL`.
5. Partition and failover tests: NOT YET IMPLEMENTED for separate hosts (see below). Run only when they exist.
6. Teardown: `CONFIRM_TEARDOWN=yes-delete-validation-resources scripts/infra/gcp/teardown.sh`; then confirm in the console that no `aigov-val` resource remains.

## What is missing before T13 can close
- Cross-host network partition, failover, fencing and recovery tests. The external-host test states they are not covered. Writing them is engineering work on test code, not on infrastructure. They are outside this document and need an owner decision on scope.
