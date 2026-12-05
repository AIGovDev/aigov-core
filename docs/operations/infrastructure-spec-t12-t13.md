# Infrastructure specification: T12 (independent Linux VM) and T13 (separate Core hosts with managed PostgreSQL)

Status: **specification only. Nothing is provisioned.** Paid infrastructure provisioning is not approved. Costs are estimates from typical list prices, not quotes; the owner must obtain quotes from the chosen provider before approval. No credentials are created or stored by this document.

## 1. T12: independently provisioned Linux VM

Purpose: run the full Rust and Python suites, including the etcd fencing tests and the PostgreSQL process tests, on an operating system installation that is not GitHub-hosted and is provisioned for this purpose.

Minimum VM (one per run, fresh each time):

| Item | Requirement | Reason |
|---|---|---|
| OS | Ubuntu 24.04 LTS, x86_64 or arm64, fresh image | PostgreSQL 16 packages; matches `multi-host-postgres-ci` |
| CPU | 4 vCPU | The stress job width is 4 |
| Memory | 16 GB | Rust release builds plus parallel etcd and PostgreSQL processes |
| Disk | 80 GB SSD, free space ≥ 40 GB at start | Rust target about 6 GB; test temp directories up to about 8 GB; PostgreSQL data |
| Network | Outbound HTTPS to GitHub, crates.io and PyPI; no inbound ports | Dependencies and the etcd tarball (SHA-256 pinned) |
| Access | SSH key of the owner, passwordless sudo for package installation only | Install PostgreSQL 16, etcd, Rust, Python |
| Runner (optional) | GitHub self-hosted runner, ephemeral mode, labels `self-hosted,Linux,X64` (or `ARM64`) and `aigov-nightly`, on this VM only | Lets `nightly-full-validation` and `release-validation` run here |

Procedure:
1. Provision the VM from a fresh image; record the image ID and kernel version.
2. Record `date`, `timedatectl` (clock sync) and `nproc`, `free -m`, `df -h` at start.
3. Clone the repository at the exact commit; `git rev-parse HEAD` must match the commit under test.
4. Run the same commands as `release-validation.yml`: Rust `cargo test --all --locked -- --test-threads=1`; Python `pytest -q` with the environment of that job.
5. Keep all logs; record exit codes; record `uptime` and memory and disk at the end.

Acceptance criteria (T12 is complete only if all hold):
- The VM is not GitHub-hosted and is provisioned for this purpose (image ID and provider recorded).
- The full Rust and Python suites pass on the VM at the named commit, with no skipped test that was run on CI and passed there.
- The etcd isolation test passes, or its failure is diagnosed from the member logs it now prints (no assertion or bound changed to make it pass).
- Logs and environment records are kept with the commit.

Estimated cost: one 4 vCPU, 16 GB VM for about one hour per run. Order of a few USD per run on common cloud list prices; a standing VM is a few tens of USD per month (estimate, not quoted).

Teardown:
1. Deregister the runner (`gh api -X DELETE repos/AIGovDev/aigov-core/actions/runners/<id>`), if used.
2. Copy the logs and the environment record to the evidence location.
3. Delete the VM, its disks and its snapshots; confirm in the provider console that none remain.
4. Revoke the SSH key used for the run.

## 2. T13: separate Core hosts and managed PostgreSQL

Purpose: show that Core processes on separate hosts (separate kernels, filesystems and clocks) share one managed PostgreSQL and one etcd quorum, and that concurrency, network partitions, failover, fencing and recovery behave as the tests state.

Topology (three Linux hosts plus one managed PostgreSQL, all in one private network, in different availability zones where the provider supports it):

```text
            private subnet 10.x.0.0/24 (no public ingress except SSH from the owner's address)
  host-a  Core + etcd m1  -----+
  host-b  Core + etcd m2  -----+-----  managed PostgreSQL 16 (TLS required, private endpoint)
  host-c  etcd m3 (no Core) ---+
```

Why three hosts: the etcd quorum needs two of three members, and the fencing tests kill and partition members. Hosts a and b each run a Core; host c is a tie-breaker so that losing either Core host does not lose the quorum.

Host requirements (each of the three):

| Item | Requirement |
|---|---|
| OS | Ubuntu 24.04 LTS, fresh image, identical on all three |
| CPU / memory | 2 vCPU, 4 GB (host-c: 1 vCPU, 2 GB) |
| Disk | 30 GB SSD |
| Clock | NTP enabled (`timedatectl`), recorded skew below 50 ms before the run |
| Firewall | Allow 2379, 2380 (etcd), the Core HTTP port, SSH from the owner only; deny others |
| Partition tool | `iptables` on the test hosts only, to cut links for the asymmetric-partition tests; rules removed at teardown |

Managed PostgreSQL requirements:

| Item | Requirement |
|---|---|
| Version | PostgreSQL 16 |
| Size | 2 vCPU, 4 GB, 50 GB storage |
| Network | Private endpoint reachable from host-a and host-b only; TLS required; no public endpoint |
| Role | A dedicated test role, not the provider's superuser; a dedicated test database |
| Durability | Synchronous standby available if the synchronous-commit tests are run (the provider's HA option); record which is used |
| Data | Synthetic test data only; no production data |

Environment for the external-host test (`python/tests/test_distributed_external_hosts.py`): `AIGOV_TEST_EXTERNAL_HOSTS` (host-a and host-b addresses), `AIGOV_TEST_EXTERNAL_DB_URL` (TLS connection string, test role), `AIGOV_TEST_EXTERNAL_AGENT_KEY` and `AIGOV_TEST_EXTERNAL_TENANT` (generated for the run and deleted after it), `AIGOV_TEST_EXTERNAL_PAIRS`. The keys are per-run test keys, never production keys.

Procedure:
1. Provision the three hosts and the database; record provider, region, zones, image IDs and kernel versions.
2. Record clock skew between the hosts and the database host.
3. Deploy the Core binary built from the exact commit, with the same migration step as the CI job.
4. Start etcd members (m1 on host-a, m2 on host-b, m3 on host-c) with the peer URLs of the private addresses.
5. Run the external-host tests; keep all logs, including the etcd member logs and the event log.
6. Record each partition and its removal (time and rule).

Acceptance criteria (T13 is complete only if all hold):
- Core processes run on two separate hosts with separate kernels and filesystems, and the managed database is outside both.
- The external-host tests pass for concurrency, network partitions, failover, fencing and recovery, as listed in their docstrings.
- Every partition rule is recorded and removed; no test leaves a host partitioned.
- Negative controls fail as expected (a refused authorization stays refused on both hosts).

Estimated cost: three small VMs and one managed PostgreSQL 16 with 2 vCPU and 4 GB, for a few days of tests: a few tens of USD in total (estimate, not quoted). A standing setup is a few tens of USD per month plus the database; the cost depends on the provider and region.

Teardown:
1. Remove partition rules on all hosts (`iptables -F` on test hosts only, after confirming they are the test hosts).
2. Copy the logs and the environment record to the evidence location.
3. Revoke the per-run test keys and delete the test role.
4. Delete the managed database (and its automatic backups per the provider's retention), the three VMs, their disks and snapshots.
5. Confirm in the provider console that no billable resource remains.

## 3. Owner actions

- Approve provisioning (not approved yet).
- Choose provider, region and budget; obtain quotes.
- Provide SSH access for the owner's address and the names of the test accounts.
- Approve the teardown date.
